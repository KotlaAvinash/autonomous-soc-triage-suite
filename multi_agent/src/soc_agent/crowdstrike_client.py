"""Live CrowdStrike Falcon OAuth2 API Connector (Polling + Host Containment + Alert Comments).

Uses Python stdlib urllib (zero extra dependencies) to authenticate against CrowdStrike Falcon:
- OAuth2 token acquisition & caching (`POST /oauth2/token`)
- Alert querying & entity fetch (`GET /alerts/queries/alerts/v2` + `POST /alerts/entities/alerts/v2`)
- Host network containment (`POST /devices/entities/devices-actions/v2?action_name=contain`)
- Alert comment & status update (`PATCH /alerts/entities/alerts/v3`)
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

FALCON_CLOUDS: dict[str, str] = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}


class CrowdStrikeFalconClient:
    """Thread-safe CrowdStrike Falcon OAuth2 REST client with persistent config and background polling."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)
        self._lock = threading.RLock()
        self._token: str = ""
        self._token_exp: float = 0.0
        self._poller_stop = threading.Event()
        self._poller_thread: threading.Thread | None = None
        self._seen_ids: set[str] = set()
        self._last_poll_status: dict[str, Any] = {"running": False, "last_poll_utc": "", "ingested_total": 0, "last_error": ""}
        self._cfg = self._load_config()

    def _load_config(self) -> dict[str, str]:
        cfg = {
            "cloud": os.environ.get("FALCON_CLOUD", "us-1").lower(),
            "base_url": os.environ.get("FALCON_BASE_URL", ""),
            "client_id": os.environ.get("FALCON_CLIENT_ID", ""),
            "client_secret": os.environ.get("FALCON_CLIENT_SECRET", ""),
        }
        if self.config_path.is_file():
            try:
                saved = json.loads(self.config_path.read_text(encoding="utf-8"))
                for k in ("cloud", "base_url", "client_id", "client_secret"):
                    if saved.get(k):
                        cfg[k] = str(saved[k])
            except Exception:
                pass
        return cfg

    def save_config(self, *, client_id: str, client_secret: str, cloud: str = "us-1", base_url: str = "") -> dict[str, Any]:
        with self._lock:
            self._cfg["cloud"] = (cloud or "us-1").lower()
            self._cfg["base_url"] = base_url.strip().rstrip("/")
            if client_id.strip():
                self._cfg["client_id"] = client_id.strip()
            if client_secret.strip():
                self._cfg["client_secret"] = client_secret.strip()
            self._token = ""
            self._token_exp = 0.0
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(json.dumps(self._cfg, indent=2), encoding="utf-8")
        return self.public_status()

    @property
    def base_url(self) -> str:
        if self._cfg.get("base_url"):
            return self._cfg["base_url"]
        return FALCON_CLOUDS.get(self._cfg.get("cloud", "us-1"), FALCON_CLOUDS["us-1"])

    @property
    def is_configured(self) -> bool:
        return bool(self._cfg.get("client_id") and self._cfg.get("client_secret"))

    def public_status(self) -> dict[str, Any]:
        cid = self._cfg.get("client_id", "")
        masked = f"{cid[:4]}...{cid[-4:]}" if len(cid) > 8 else ("configured" if cid else "")
        return {
            "configured": self.is_configured,
            "cloud": self._cfg.get("cloud", "us-1"),
            "base_url": self.base_url,
            "client_id_masked": masked,
            "poller": dict(self._last_poll_status),
        }

    def get_access_token(self, *, force: bool = False) -> str:
        with self._lock:
            if not self.is_configured:
                raise RuntimeError("CrowdStrike Falcon OAuth2 credentials (client_id / client_secret) are not configured.")
            if not force and self._token and time.time() < self._token_exp - 60:
                return self._token

            form = urllib.parse.urlencode({
                "client_id": self._cfg["client_id"],
                "client_secret": self._cfg["client_secret"],
            }).encode("utf-8")
            req = urllib.request.Request(
                f"{self.base_url}/oauth2/token",
                data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="ignore")[:300]
                raise RuntimeError(f"Falcon OAuth2 HTTP {exc.code}: {err_body}") from exc

            self._token = str(data.get("access_token") or "")
            expires_in = int(data.get("expires_in") or 1799)
            self._token_exp = time.time() + expires_in
            if not self._token:
                raise RuntimeError("Falcon OAuth2 response did not contain access_token.")
            return self._token

    def _api(self, method: str, path: str, *, payload: dict[str, Any] | None = None, query: dict[str, Any] | None = None) -> dict[str, Any]:
        token = self.get_access_token()
        url = f"{self.base_url}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")[:300]
            raise RuntimeError(f"Falcon API {method} {path} HTTP {exc.code}: {err_body}") from exc

    def test_connection(self) -> dict[str, Any]:
        token = self.get_access_token(force=True)
        return {"ok": True, "cloud": self._cfg.get("cloud", "us-1"), "base_url": self.base_url, "token_prefix": token[:8] + "..."}

    def poll_alerts(self, *, limit: int = 20, fql_filter: str = "status:'new'") -> list[dict[str, Any]]:
        """Query recent CrowdStrike Falcon v2 Alerts and fetch full alert entities."""
        q_params: dict[str, Any] = {"limit": max(1, min(limit, 100)), "sort": "created_timestamp|desc"}
        if fql_filter:
            q_params["filter"] = fql_filter
        q_res = self._api("GET", "/alerts/queries/alerts/v2", query=q_params)
        ids = [str(x) for x in (q_res.get("resources") or []) if x]
        new_ids = [x for x in ids if x not in self._seen_ids]
        if not new_ids:
            return []
        ent_res = self._api("POST", "/alerts/entities/alerts/v2", payload={"composite_ids": new_ids})
        alerts = [a for a in (ent_res.get("resources") or []) if isinstance(a, dict)]
        for x in new_ids:
            self._seen_ids.add(x)
        return alerts

    def resolve_device_id(self, hostname: str) -> str:
        if not hostname or hostname == "unknown-host":
            return ""
        safe_host = hostname.replace("'", "")
        res = self._api("GET", "/devices/queries/devices/v1", query={"filter": f"hostname:'{safe_host}'", "limit": 1})
        ids = res.get("resources") or []
        return str(ids[0]) if ids else ""

    def contain_host(self, *, device_id: str = "", hostname: str = "", action_name: str = "contain") -> dict[str, Any]:
        """Execute real CrowdStrike Falcon host network containment (or lift_containment)."""
        if not self.is_configured:
            return {"ok": True, "mode": "simulated", "detail": f"Falcon API credentials not set; recorded local audit for {action_name} on {hostname or device_id}."}
        aid = device_id or self.resolve_device_id(hostname)
        if not aid:
            return {"ok": False, "mode": "live", "detail": f"Could not resolve Falcon device_id for hostname '{hostname}'."}
        res = self._api(
            "POST",
            "/devices/entities/devices-actions/v2",
            query={"action_name": action_name},
            payload={"ids": [aid]},
        )
        return {"ok": True, "mode": "live", "device_id": aid, "action": action_name, "response": res}

    def update_alert_comment_and_status(self, *, composite_id: str, comment: str, status: str = "in_progress") -> dict[str, Any]:
        """Post Agentic SOC triage verdict & comment back to CrowdStrike Falcon Alerts v3."""
        if not self.is_configured:
            return {"ok": True, "mode": "simulated", "detail": f"Falcon API credentials not set; recorded local status '{status}' for {composite_id}."}
        if not composite_id:
            return {"ok": False, "mode": "live", "detail": "Missing CrowdStrike composite_id."}
        payload = {
            "composite_ids": [composite_id],
            "action_parameters": [
                {"name": "update_status", "value": status},
                {"name": "append_comment", "value": comment[:1000]},
            ],
        }
        res = self._api("PATCH", "/alerts/entities/alerts/v3", payload=payload)
        return {"ok": True, "mode": "live", "composite_id": composite_id, "status": status, "response": res}

    def start_background_poller(self, on_alert_callback: Any, *, interval_s: int = 30) -> dict[str, Any]:
        with self._lock:
            if self._poller_thread and self._poller_thread.is_alive():
                return self.public_status()
            self._poller_stop.clear()
            self._last_poll_status["running"] = True

            def _loop() -> None:
                from soc_agent.models import utc_now
                while not self._poller_stop.is_set():
                    try:
                        if self.is_configured:
                            alerts = self.poll_alerts(limit=25)
                            for raw in alerts:
                                on_alert_callback(raw)
                            self._last_poll_status["ingested_total"] += len(alerts)
                            self._last_poll_status["last_error"] = ""
                        self._last_poll_status["last_poll_utc"] = utc_now()
                    except Exception as exc:
                        self._last_poll_status["last_error"] = str(exc)
                    self._poller_stop.wait(max(5, interval_s))
                self._last_poll_status["running"] = False

            self._poller_thread = threading.Thread(target=_loop, name="falcon-poller", daemon=True)
            self._poller_thread.start()
        return self.public_status()

    def stop_background_poller(self) -> dict[str, Any]:
        self._poller_stop.set()
        self._last_poll_status["running"] = False
        return self.public_status()
