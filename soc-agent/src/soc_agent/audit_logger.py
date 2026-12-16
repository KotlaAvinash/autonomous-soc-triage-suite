"""Structured Per-Alert Log Archiver & Audit Trail for Autonomous Agentic SOC.

Creates a clean, self-contained audit folder for every CrowdStrike alert:
    data/alerts/<alert_id>/
      ├── raw_crowdstrike_alert.json   (original payload + SHA-256 integrity hash)
      ├── normalized_alert.json        (normalized telemetry & extracted IOCs)
      ├── deployment_plan.json         (alert category, Core Team + Sub-Agent roster)
      ├── agent_comms.jsonl            (ordered sequence of every thinking/discussion/Q&A message)
      ├── alignment_record.json        (Supervisor Q&A + Core Team alignment votes)
      ├── graph.json                   (Agent Deployment & Communication Graph snapshot)
      ├── entity_graph.json            (Host/User/Process/IOC Attack Correlation Graph)
      └── agents/<agent_id>.json       (per-agent inputs, reasoning trace, & output)
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from soc_agent.models import utc_now


class AlertAuditLogger:
    """Writes structured, replayable JSON/JSONL logs for every alert and deployed agent."""

    def __init__(self, data_dir: Path) -> None:
        self.alerts_root = Path(data_dir) / "alerts"
        self.alerts_root.mkdir(parents=True, exist_ok=True)

    def alert_dir(self, alert_id: str) -> Path:
        d = self.alerts_root / alert_id
        d.mkdir(parents=True, exist_ok=True)
        (d / "agents").mkdir(exist_ok=True)
        return d

    def _write_json(self, path: Path, obj: Any) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return path

    def save_raw_and_normalized(self, alert_id: str, raw_payload: dict[str, Any], normalized: dict[str, Any]) -> dict[str, str]:
        ad = self.alert_dir(alert_id)
        raw_bytes = json.dumps(raw_payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        self._write_json(ad / "raw_crowdstrike_alert.json", {
            "alert_id": alert_id,
            "captured_utc": utc_now(),
            "payload_sha256": raw_sha256,
            "raw_payload": raw_payload,
        })
        self._write_json(ad / "normalized_alert.json", normalized)
        return {"alert_dir": str(ad), "payload_sha256": raw_sha256}

    def save_deployment_plan(self, alert_id: str, plan: dict[str, Any]) -> None:
        self._write_json(self.alert_dir(alert_id) / "deployment_plan.json", plan)

    def append_comm_event(self, alert_id: str, msg: dict[str, Any]) -> None:
        p = self.alert_dir(alert_id) / "agent_comms.jsonl"
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(msg, ensure_ascii=False, default=str) + "\n")

    def save_agent_record(self, alert_id: str, agent_id: str, record: dict[str, Any]) -> None:
        self._write_json(self.alert_dir(alert_id) / "agents" / f"{agent_id}.json", record)

    def save_alignment_record(self, alert_id: str, record: dict[str, Any]) -> None:
        self._write_json(self.alert_dir(alert_id) / "alignment_record.json", record)

    def save_graphs(self, alert_id: str, agent_graph: dict[str, Any], entity_graph: dict[str, Any]) -> None:
        ad = self.alert_dir(alert_id)
        self._write_json(ad / "graph.json", agent_graph)
        self._write_json(ad / "entity_graph.json", entity_graph)

    def save_agent_decision_log(self, alert_id: str, log_payload: dict[str, Any]) -> None:
        self._write_json(self.alert_dir(alert_id) / "agent_decision_log.json", log_payload)

    def load_agent_decision_log(self, alert_id: str) -> dict[str, Any] | None:
        p = self.alerts_root / alert_id / "agent_decision_log.json"
        if not p.is_file():
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    def list_saved_artifacts(self, alert_id: str) -> list[str]:
        ad = self.alerts_root / alert_id
        if not ad.is_dir():
            return []
        return sorted(str(p.relative_to(ad)).replace("\\", "/") for p in ad.rglob("*") if p.is_file())
