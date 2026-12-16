"""Clean REST + SSE HTTP Server for the Autonomous Agentic SOC Platform.

Ready to connect directly to any pre-built external SOC dashboard (full CORS + JSON + SSE + outbound webhooks)
AND serves the built-in Agentic SOC Dashboard at `/`.
"""
from __future__ import annotations

import json
import queue
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from soc_agent.containment import request_crowdstrike_containment
from soc_agent.crowdstrike_client import CrowdStrikeFalconClient
from soc_agent.graph_builder import build_agent_graph, build_entity_graph
from soc_agent.models import normalize_crowdstrike_alert, sample_crowdstrike_alerts
from soc_agent.orchestrator import SOCOrchestrator
from soc_agent.reports import generate_soc_reports
from soc_agent.store import SOCStore


class _SOCServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    store: SOCStore
    orchestrator: SOCOrchestrator
    falcon: CrowdStrikeFalconClient
    web_dir: Path

    def handle_error(self, request: Any, client_address: Any) -> None:
        import sys
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class _SOCHandler(BaseHTTPRequestHandler):
    server: _SOCServer

    def log_message(self, fmt: str, *args: Any) -> None:
        return  # quiet console output

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _send_json(self, code: int, body: Any) -> None:
        raw = json.dumps(body, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Any:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 20 * 1024 * 1024))
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(parsed.query)
        store = self.server.store

        # Built-in Agentic SOC Dashboard
        if path in ("/", "/index.html"):
            idx = self.server.web_dir / "index.html"
            if idx.is_file():
                data = idx.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self._send_json(404, {"error": "dashboard not found"})
            return

        if path == "/api/health":
            self._send_json(200, {
                "ok": True,
                "service": "defentra-soc-agent",
                "webhooks": store.list_webhooks(),
                "crowdstrike": self.server.falcon.public_status(),
                "harness": self.server.orchestrator.harness.status(),
            })
            return

        if path == "/api/harness/status":
            self._send_json(200, self.server.orchestrator.harness.status())
            return

        if path == "/api/evolution/status":
            self._send_json(200, self.server.orchestrator.evolution.status())
            return

        if path == "/api/crowdstrike/status":
            self._send_json(200, self.server.falcon.public_status())
            return

        if path == "/api/alerts":
            alerts = store.list_alerts(
                tier=(qs.get("tier") or [""])[0],
                priority=(qs.get("priority") or [""])[0],
                verdict=(qs.get("verdict") or [""])[0],
            )
            self._send_json(200, {"alerts": alerts, "count": len(alerts)})
            return

        if path == "/api/stream":
            self._stream_sse(None)
            return

        segs = [s for s in path.split("/") if s]
        if len(segs) >= 3 and segs[0] == "api" and segs[1] == "alerts":
            aid = segs[2]
            if len(segs) == 3:
                detail = store.get_alert(aid)
                if not detail:
                    self._send_json(404, {"error": "alert not found"})
                    return
                self._send_json(200, detail)
                return
            sub = segs[3]
            if sub == "graph":
                detail = store.get_alert(aid)
                if not detail:
                    self._send_json(404, {"error": "alert not found"})
                    return
                self._send_json(200, build_agent_graph(detail))
                return
            if sub == "entity-graph":
                detail = store.get_alert(aid)
                if not detail:
                    self._send_json(404, {"error": "alert not found"})
                    return
                self._send_json(200, build_entity_graph(detail))
                return
            if sub == "audit-files":
                files = self.server.orchestrator.audit.list_saved_artifacts(aid)
                self._send_json(200, {"alert_id": aid, "files": files})
                return
            if sub == "agent-logs":
                log_data = self.server.orchestrator.audit.load_agent_decision_log(aid)
                if not log_data:
                    self._send_json(404, {"error": "agent logs not found for alert"})
                    return
                if (qs.get("download") or [""])[0] in ("1", "true", "yes"):
                    raw = json.dumps(log_data, indent=2, ensure_ascii=False, default=str).encode("utf-8")
                    self.send_response(200)
                    self._cors()
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Disposition", f'attachment; filename="{aid}_agent_decision_log.json"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self._send_json(200, log_data)
                return
            if sub == "stream":
                self._stream_sse(aid)
                return
            if sub == "report":
                fmt = ((qs.get("format") or qs.get("fmt") or ["md"])[0]).lower()
                detail = store.get_alert(aid)
                if not detail:
                    self._send_json(404, {"error": "alert not found"})
                    return
                rep_file = store.reports_dir / aid / f"{aid}_report.{fmt}"
                if not rep_file.is_file():
                    generate_soc_reports(detail, store.reports_dir)
                if not rep_file.is_file():
                    self._send_json(400, {"error": f"unsupported format {fmt}"})
                    return
                data = rep_file.read_bytes()
                ctype = {
                    "md": "text/markdown; charset=utf-8",
                    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "pdf": "application/pdf",
                }.get(fmt, "application/octet-stream")
                self.send_response(200)
                self._cors()
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition", f'attachment; filename="{rep_file.name}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/")
        store = self.server.store
        orch = self.server.orchestrator

        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json(400, {"error": f"invalid JSON: {exc}"})
            return

        if path == "/api/ingest/crowdstrike":
            items = body if isinstance(body, list) else body.get("alerts") if isinstance(body, dict) and isinstance(body.get("alerts"), list) else [body]
            created_ids: list[str] = []
            for item in items:
                if isinstance(item, dict):
                    norm = normalize_crowdstrike_alert(item)
                    created_ids.append(orch.submit_alert(norm))
            self._send_json(202, {"ok": True, "ingested": len(created_ids), "alert_ids": created_ids})
            return

        if path == "/api/ingest/samples":
            created_ids = []
            for raw in sample_crowdstrike_alerts():
                norm = normalize_crowdstrike_alert(raw)
                created_ids.append(orch.submit_alert(norm))
            self._send_json(202, {"ok": True, "ingested": len(created_ids), "alert_ids": created_ids})
            return

        if path == "/api/webhooks/register":
            url = str(body.get("url") or "").strip() if isinstance(body, dict) else ""
            if not url.startswith(("http://", "https://")):
                self._send_json(400, {"error": "valid http(s) url required"})
                return
            store.register_webhook(url)
            self._send_json(200, {"ok": True, "webhooks": store.list_webhooks()})
            return

        if path == "/api/crowdstrike/config":
            if not isinstance(body, dict):
                self._send_json(400, {"error": "JSON object required"})
                return
            st = self.server.falcon.save_config(
                client_id=str(body.get("client_id") or ""),
                client_secret=str(body.get("client_secret") or ""),
                cloud=str(body.get("cloud") or "us-1"),
                base_url=str(body.get("base_url") or ""),
            )
            self._send_json(200, {"ok": True, "crowdstrike": st})
            return

        if path == "/api/crowdstrike/test":
            try:
                res = self.server.falcon.test_connection()
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/crowdstrike/poll":
            limit = int(body.get("limit") or 20) if isinstance(body, dict) else 20
            fql = str(body.get("filter") or "status:'new'") if isinstance(body, dict) else "status:'new'"
            try:
                raw_alerts = self.server.falcon.poll_alerts(limit=limit, fql_filter=fql)
                created_ids = [orch.submit_alert(normalize_crowdstrike_alert(a)) for a in raw_alerts]
                self._send_json(200, {"ok": True, "polled": len(created_ids), "alert_ids": created_ids})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/crowdstrike/poller/start":
            interval = int(body.get("interval_s") or 30) if isinstance(body, dict) else 30
            st = self.server.falcon.start_background_poller(
                lambda raw: orch.submit_alert(normalize_crowdstrike_alert(raw)),
                interval_s=interval,
            )
            self._send_json(200, {"ok": True, "crowdstrike": st})
            return

        if path == "/api/crowdstrike/poller/stop":
            st = self.server.falcon.stop_background_poller()
            self._send_json(200, {"ok": True, "crowdstrike": st})
            return

        if path == "/api/evolution/rollback":
            rid = str(body.get("rule_id") or "") if isinstance(body, dict) else ""
            reason = str(body.get("reason") or "") if isinstance(body, dict) else ""
            rolled = orch.evolution.rollback_rule(rid, reason=reason)
            self._send_json(200 if rolled else 404, {"ok": bool(rolled), "rule": rolled})
            return

        segs = [s for s in path.split("/") if s]
        if len(segs) == 4 and segs[0] == "api" and segs[1] == "alerts" and segs[3] == "feedback":
            aid = segs[2]
            detail = store.get_alert(aid)
            if not detail:
                self._send_json(404, {"error": "alert not found"})
                return
            verdict = str(body.get("verified_verdict") or detail.get("verdict") or "True Positive") if isinstance(body, dict) else "True Positive"
            solution = str(body.get("effective_solution") or "") if isinstance(body, dict) else ""
            analyst = str(body.get("analyst") or "soc-analyst") if isinstance(body, dict) else "soc-analyst"
            note = str(body.get("note") or "") if isinstance(body, dict) else ""
            res = orch.evolution.record_outcome(
                alert_detail=detail,
                verified_verdict=verdict,
                effective_solution=solution,
                analyst=analyst,
                note=note,
            )
            self._send_json(200, res)
            return

        if len(segs) == 4 and segs[0] == "api" and segs[1] == "alerts" and segs[3] == "contain":
            aid = segs[2]
            action_name = str(body.get("action") or "contain") if isinstance(body, dict) else "contain"
            note = str(body.get("note") or "") if isinstance(body, dict) else ""
            try:
                res = request_crowdstrike_containment(
                    alert_id=aid,
                    store=store,
                    orchestrator=orch,
                    falcon=self.server.falcon,
                    action=action_name,
                    note=note,
                )
                self._send_json(200, res)
            except KeyError:
                self._send_json(404, {"error": "alert not found"})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if len(segs) == 4 and segs[0] == "api" and segs[1] == "alerts" and segs[3] == "remediate":
            aid = segs[2]
            action_id = str(body.get("action_id") or "") if isinstance(body, dict) else ""
            note = str(body.get("note") or "Approved via SOC Dashboard") if isinstance(body, dict) else "Approved"
            detail = store.get_alert(aid)
            falcon_result: dict[str, Any] = {"mode": "local"}
            if detail:
                try:
                    if action_id == "cs_contain_host":
                        raw_p = (detail.get("normalized") or {}).get("raw_payload") or {}
                        dev_id = str((raw_p.get("device") or {}).get("device_id") or "")
                        falcon_result = self.server.falcon.contain_host(
                            device_id=dev_id, hostname=str(detail.get("hostname") or ""), action_name="contain"
                        )
                    elif action_id == "fp_close":
                        falcon_result = self.server.falcon.update_alert_comment_and_status(
                            composite_id=str(detail.get("external_id") or ""),
                            comment=f"[Autonomous SOC Agent] {detail.get('verdict')} ({detail.get('tier')}/{detail.get('priority')}): {detail.get('fp_rationale')}",
                            status="closed",
                        )
                    else:
                        falcon_result = self.server.falcon.update_alert_comment_and_status(
                            composite_id=str(detail.get("external_id") or ""),
                            comment=f"[Autonomous SOC Agent] Action '{action_id}' executed: {note}",
                            status="in_progress",
                        )
                except Exception as exc:
                    falcon_result = {"ok": False, "mode": "live", "error": str(exc)}
            full_note = f"{note} [Falcon: {falcon_result.get('mode', 'local')}]"
            ok = store.execute_remediation(aid, action_id, full_note)
            self._send_json(200 if ok else 404, {"ok": ok, "alert_id": aid, "action_id": action_id, "falcon": falcon_result})
            return

        self._send_json(404, {"error": "not found"})

    def _stream_sse(self, alert_id: str | None) -> None:
        self.send_response(200)
        self._cors()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        q = self.server.store.subscribe(alert_id)
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    evt = q.get(timeout=15)
                    chunk = f"event: {evt['event']}\ndata: {json.dumps(evt, default=str)}\n\n".encode("utf-8")
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.store.unsubscribe(q, alert_id)


def start_server(data_dir: Path, web_dir: Path, *, port: int = 8800) -> _SOCServer:
    store = SOCStore(data_dir)
    orch = SOCOrchestrator(store)
    falcon = CrowdStrikeFalconClient(Path(data_dir) / "falcon_config.json")
    srv = None
    for cand in range(port, port + 20):
        try:
            srv = _SOCServer(("127.0.0.1", cand), _SOCHandler)
            if cand != port:
                print(f"[soc] Port {port} busy; bound automatically to port {cand}.")
            break
        except OSError:
            continue
    if srv is None:
        srv = _SOCServer(("127.0.0.1", 0), _SOCHandler)
    srv.store = store
    srv.orchestrator = orch
    srv.falcon = falcon
    srv.web_dir = Path(web_dir)
    return srv
