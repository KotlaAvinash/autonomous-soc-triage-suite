"""SQLite persistence + per-alert JSONL communication logs + real-time SSE pub/sub."""
from __future__ import annotations

import json
import queue
import sqlite3
import threading
from pathlib import Path
from typing import Any

from soc_agent.models import NormalizedAlert, utc_now


class SOCStore:
    """Thread-safe SQLite store for SOC alerts, deployed agents, comms logs, verdicts, and webhooks."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir = self.data_dir / "logs"
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir = self.data_dir / "reports"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "soc.db"
        self._lock = threading.RLock()
        self._subscribers: dict[str, list[queue.Queue]] = {}
        self._global_subs: list[queue.Queue] = []
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), check_same_thread=False)
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self) -> None:
        with self._lock, self._connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    external_id TEXT,
                    source TEXT,
                    title TEXT,
                    hostname TEXT,
                    username TEXT,
                    tactic TEXT,
                    technique_id TEXT,
                    raw_severity TEXT,
                    status TEXT DEFAULT 'queued',
                    tier TEXT DEFAULT 'L1',
                    severity TEXT DEFAULT 'medium',
                    priority TEXT DEFAULT 'P3',
                    verdict TEXT DEFAULT 'pending',
                    confidence REAL DEFAULT 0.0,
                    root_cause TEXT DEFAULT '',
                    fp_rationale TEXT DEFAULT '',
                    remediation_json TEXT DEFAULT '[]',
                    deployment_plan_json TEXT DEFAULT '{}',
                    normalized_json TEXT,
                    created_utc TEXT,
                    updated_utc TEXT
                );

                CREATE TABLE IF NOT EXISTS deployed_agents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    parent_agent_id TEXT DEFAULT '',
                    task_brief TEXT DEFAULT '',
                    status TEXT DEFAULT 'deployed',
                    output_summary TEXT DEFAULT '',
                    started_utc TEXT,
                    finished_utc TEXT
                );

                CREATE TABLE IF NOT EXISTS agent_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    ts_utc TEXT NOT NULL,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    metadata_json TEXT DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS remediation_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    status TEXT DEFAULT 'recommended',
                    executed_utc TEXT DEFAULT '',
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    created_utc TEXT NOT NULL
                );
                """
            )

    # -- Pub/Sub for SSE -------------------------------------------------------
    def subscribe(self, alert_id: str | None = None) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self._lock:
            if alert_id:
                self._subscribers.setdefault(alert_id, []).append(q)
            else:
                self._global_subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue, alert_id: str | None = None) -> None:
        with self._lock:
            if alert_id and alert_id in self._subscribers:
                self._subscribers[alert_id] = [x for x in self._subscribers[alert_id] if x is not q]
            self._global_subs = [x for x in self._global_subs if x is not q]

    def publish(self, alert_id: str, event_type: str, data: dict[str, Any]) -> None:
        evt = {"event": event_type, "alert_id": alert_id, "ts_utc": utc_now(), "data": data}
        # Append to per-alert JSONL audit log
        log_file = self.logs_dir / f"{alert_id}.jsonl"
        try:
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(evt, ensure_ascii=False) + "\n")
        except OSError:
            pass
        with self._lock:
            targets = list(self._subscribers.get(alert_id, [])) + list(self._global_subs)
        for q in targets:
            try:
                q.put_nowait(evt)
            except queue.Full:
                pass

    # -- CRUD ------------------------------------------------------------------
    def insert_alert(self, alert: NormalizedAlert) -> dict[str, Any]:
        now = utc_now()
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO alerts (
                    alert_id, external_id, source, title, hostname, username,
                    tactic, technique_id, raw_severity, status, severity,
                    normalized_json, created_utc, updated_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                """,
                [
                    alert.alert_id, alert.external_id, alert.source, alert.title,
                    alert.hostname, alert.username, alert.tactic, alert.technique_id,
                    alert.raw_severity, alert.raw_severity,
                    json.dumps(alert.to_dict(), ensure_ascii=False), now, now,
                ],
            )
        self.publish(alert.alert_id, "alert_ingested", {"title": alert.title, "hostname": alert.hostname})
        return self.get_alert(alert.alert_id) or {}

    def update_alert(self, alert_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_utc"] = utc_now()
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [alert_id]
        with self._lock, self._connect() as con:
            con.execute(f"UPDATE alerts SET {cols} WHERE alert_id = ?", vals)

    def record_agent(
        self,
        alert_id: str,
        *,
        agent_id: str,
        agent_name: str,
        role: str,
        tier: str,
        parent_agent_id: str = "",
        task_brief: str = "",
        status: str = "working",
    ) -> None:
        now = utc_now()
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO deployed_agents (
                    alert_id, agent_id, agent_name, role, tier, parent_agent_id,
                    task_brief, status, started_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [alert_id, agent_id, agent_name, role, tier, parent_agent_id, task_brief, status, now],
            )
        self.publish(
            alert_id,
            "agent_deployed",
            {"agent_id": agent_id, "agent_name": agent_name, "role": role, "tier": tier, "parent": parent_agent_id, "task_brief": task_brief},
        )

    def finish_agent(self, alert_id: str, agent_id: str, *, status: str = "completed", output_summary: str = "") -> None:
        now = utc_now()
        with self._lock, self._connect() as con:
            con.execute(
                """
                UPDATE deployed_agents
                SET status = ?, output_summary = ?, finished_utc = ?
                WHERE alert_id = ? AND agent_id = ?
                """,
                [status, output_summary, now, alert_id, agent_id],
            )
        self.publish(alert_id, "agent_completed", {"agent_id": agent_id, "status": status, "summary": output_summary})

    def log_message(
        self,
        alert_id: str,
        *,
        from_agent: str,
        to_agent: str,
        kind: str,
        subject: str,
        body: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        now = utc_now()
        meta_s = json.dumps(metadata or {}, ensure_ascii=False)
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO agent_messages (alert_id, ts_utc, from_agent, to_agent, kind, subject, body, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [alert_id, now, from_agent, to_agent, kind, subject, body, meta_s],
            )
        self.publish(
            alert_id,
            "agent_message",
            {"from": from_agent, "to": to_agent, "kind": kind, "subject": subject, "body": body, "metadata": metadata or {}},
        )

    def set_remediations(self, alert_id: str, actions: list[dict[str, Any]]) -> None:
        with self._lock, self._connect() as con:
            con.execute("DELETE FROM remediation_actions WHERE alert_id = ?", [alert_id])
            for act in actions:
                con.execute(
                    """
                    INSERT INTO remediation_actions (alert_id, action_id, title, category, status, notes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [
                        alert_id,
                        str(act.get("action_id", "")),
                        str(act.get("title", "")),
                        str(act.get("category", "containment")),
                        str(act.get("status", "recommended")),
                        str(act.get("command_or_steps", "")),
                    ],
                )
        self.update_alert(alert_id, remediation_json=json.dumps(actions, ensure_ascii=False))

    def execute_remediation(self, alert_id: str, action_id: str, note: str = "Approved by SOC analyst") -> bool:
        now = utc_now()
        with self._lock, self._connect() as con:
            cur = con.execute(
                """
                UPDATE remediation_actions
                SET status = 'executed', executed_utc = ?, notes = CASE WHEN notes = '' THEN ? ELSE notes || ' | ' || ? END
                WHERE alert_id = ? AND action_id = ?
                """,
                [now, note, note, alert_id, action_id],
            )
            ok = cur.rowcount > 0
        if ok:
            self.publish(alert_id, "remediation_executed", {"action_id": action_id, "note": note})
        return ok

    def list_alerts(self, *, tier: str = "", priority: str = "", verdict: str = "") -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tier:
            clauses.append("upper(tier) = upper(?)")
            params.append(tier)
        if priority:
            clauses.append("upper(priority) = upper(?)")
            params.append(priority)
        if verdict:
            clauses.append("lower(verdict) = lower(?)")
            params.append(verdict)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock, self._connect() as con:
            rows = con.execute(
                f"SELECT * FROM alerts {where} ORDER BY created_utc DESC LIMIT 200", params
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["agent_count"] = con.execute(
                    "SELECT count(*) FROM deployed_agents WHERE alert_id = ?", [d["alert_id"]]
                ).fetchone()[0]
                d["message_count"] = con.execute(
                    "SELECT count(*) FROM agent_messages WHERE alert_id = ?", [d["alert_id"]]
                ).fetchone()[0]
                out.append(d)
            return out

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as con:
            row = con.execute("SELECT * FROM alerts WHERE alert_id = ?", [alert_id]).fetchone()
            if not row:
                return None
            d = dict(row)
            d["normalized"] = json.loads(d.pop("normalized_json") or "{}")
            d["remediation"] = json.loads(d.pop("remediation_json") or "[]")
            d["deployment_plan"] = json.loads(d.pop("deployment_plan_json") or "{}")
            d["agents"] = [
                dict(a)
                for a in con.execute(
                    "SELECT * FROM deployed_agents WHERE alert_id = ? ORDER BY id ASC", [alert_id]
                ).fetchall()
            ]
            d["messages"] = [
                {**dict(m), "metadata": json.loads(m["metadata_json"] or "{}")}
                for m in con.execute(
                    "SELECT * FROM agent_messages WHERE alert_id = ? ORDER BY id ASC", [alert_id]
                ).fetchall()
            ]
            d["remediation_actions"] = [
                dict(ra)
                for ra in con.execute(
                    "SELECT * FROM remediation_actions WHERE alert_id = ? ORDER BY id ASC", [alert_id]
                ).fetchall()
            ]
            return d

    def get_agent_graph(self, alert_id: str) -> dict[str, Any]:
        detail = self.get_alert(alert_id)
        if not detail:
            return {"nodes": [], "edges": []}
        nodes = [
            {
                "id": a["agent_id"],
                "name": a["agent_name"],
                "role": a["role"],
                "tier": a["tier"],
                "parent_id": a["parent_agent_id"],
                "status": a["status"],
                "task_brief": a["task_brief"],
                "output_summary": a["output_summary"],
            }
            for a in detail["agents"]
        ]
        edges = []
        for idx, m in enumerate(detail["messages"], start=1):
            edges.append({
                "id": f"e{idx}",
                "from": m["from_agent"],
                "to": m["to_agent"],
                "kind": m["kind"],
                "label": m["subject"],
                "detail": m["body"],
                "ts_utc": m["ts_utc"],
            })
        return {"alert_id": alert_id, "nodes": nodes, "edges": edges}

    def register_webhook(self, url: str) -> None:
        with self._lock, self._connect() as con:
            con.execute("INSERT OR IGNORE INTO webhooks (url, created_utc) VALUES (?, ?)", [url, utc_now()])

    def list_webhooks(self) -> list[str]:
        with self._lock, self._connect() as con:
            return [r["url"] for r in con.execute("SELECT url FROM webhooks").fetchall()]

    def find_recent_duplicate(self, hostname: str, title: str, tactic: str, window_seconds: int = 600) -> str | None:
        from datetime import datetime, timezone
        with self._lock, self._connect() as con:
            row = con.execute(
                "SELECT alert_id, created_utc FROM alerts WHERE hostname=? AND title=? AND tactic=? AND status='triaged' ORDER BY created_utc DESC LIMIT 1",
                (hostname, title, tactic),
            ).fetchone()
            if not row:
                return None
            try:
                created = datetime.fromisoformat(str(row["created_utc"]).replace("Z", "+00:00"))
                if (datetime.now(timezone.utc) - created).total_seconds() <= window_seconds:
                    return str(row["alert_id"])
            except Exception:
                return None
        return None
