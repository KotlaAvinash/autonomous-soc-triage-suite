"""Thread-safe SQLite Incident Store for Stateful L1 / L2 HITL / L3 War-Room Workflows."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


class IncidentStore:
    """Persists triaged SOC incidents, HITL approval decisions, L3 SLA deadlines, and audit history."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    alert_id TEXT PRIMARY KEY,
                    source TEXT,
                    rule_title TEXT,
                    host TEXT,
                    user_name TEXT,
                    alert_type TEXT,
                    triage_verdict TEXT,
                    severity TEXT,
                    priority TEXT,
                    tier TEXT,
                    status TEXT,
                    sla_deadline_utc TEXT,
                    created_utc TEXT,
                    updated_utc TEXT,
                    payload_json TEXT,
                    audit_json TEXT
                )
                """
            )

    def upsert_incident(self, raw_alert: dict[str, Any], triage_result: dict[str, Any]) -> dict[str, Any]:
        now = _utc_now()
        tier = str(triage_result["routing"]["escalate_to"])
        if tier == "L1":
            status = "auto_closed"
            sla_mins = 240
        elif tier == "L2":
            status = "pending_hitl"
            sla_mins = 30
        else:
            status = "war_room_active"
            sla_mins = 15

        sla_deadline = (now + timedelta(minutes=sla_mins)).isoformat()
        aid = str(triage_result["alert_id"])
        audit = [
            {
                "ts_utc": now.isoformat(),
                "actor": "Autonomous SOC Pipeline",
                "action": f"triaged_to_{tier}",
                "note": f"Classified as {triage_result['classification']['alert_type']} ({triage_result['classification']['priority']}/{triage_result['classification']['severity']}).",
            }
        ]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    alert_id, source, rule_title, host, user_name, alert_type,
                    triage_verdict, severity, priority, tier, status,
                    sla_deadline_utc, created_utc, updated_utc, payload_json, audit_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    alert_type=excluded.alert_type,
                    triage_verdict=excluded.triage_verdict,
                    severity=excluded.severity,
                    priority=excluded.priority,
                    tier=excluded.tier,
                    status=excluded.status,
                    sla_deadline_utc=excluded.sla_deadline_utc,
                    updated_utc=excluded.updated_utc,
                    payload_json=excluded.payload_json,
                    audit_json=excluded.audit_json
                """,
                (
                    aid,
                    str(raw_alert.get("source") or "siem"),
                    str(raw_alert.get("rule_title") or aid),
                    str(raw_alert.get("host") or "unknown-host"),
                    str(raw_alert.get("user") or "unknown"),
                    str(triage_result["classification"]["alert_type"]),
                    str(triage_result["classification"]["triage_verdict"]),
                    str(triage_result["classification"]["severity"]),
                    str(triage_result["classification"]["priority"]),
                    tier,
                    status,
                    sla_deadline,
                    now.isoformat(),
                    now.isoformat(),
                    json.dumps(triage_result, ensure_ascii=False, default=str),
                    json.dumps(audit, ensure_ascii=False),
                ),
            )
        return self.get_incident(aid) or {}

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "alert_id": row["alert_id"],
            "source": row["source"],
            "rule_title": row["rule_title"],
            "host": row["host"],
            "user": row["user_name"],
            "alert_type": row["alert_type"],
            "triage_verdict": row["triage_verdict"],
            "severity": row["severity"],
            "priority": row["priority"],
            "tier": row["tier"],
            "status": row["status"],
            "sla_deadline_utc": row["sla_deadline_utc"],
            "created_utc": row["created_utc"],
            "updated_utc": row["updated_utc"],
            "triage": json.loads(row["payload_json"]),
            "audit_log": json.loads(row["audit_json"]),
        }

    def list_incidents(self, *, tier: str = "", status: str = "") -> list[dict[str, Any]]:
        query = "SELECT * FROM incidents WHERE 1=1"
        params: list[Any] = []
        if tier:
            query += " AND tier = ?"
            params.append(tier.upper())
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY updated_utc DESC"
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_incident(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE alert_id = ?", (alert_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def decide_hitl(self, alert_id: str, *, action: str = "approve", analyst: str = "soc-analyst", note: str = "") -> dict[str, Any] | None:
        inc = self.get_incident(alert_id)
        if not inc:
            return None
        now = _utc_now().isoformat()
        new_status = "approved_executed" if action == "approve" else "rejected_closed"
        audit = list(inc["audit_log"])
        audit.append({
            "ts_utc": now,
            "actor": analyst,
            "action": f"hitl_{action}",
            "note": note or ("Approved high-impact containment & account disable." if action == "approve" else "Rejected containment and closed incident."),
        })
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE incidents SET status = ?, updated_utc = ?, audit_json = ? WHERE alert_id = ?",
                (new_status, now, json.dumps(audit, ensure_ascii=False), alert_id),
            )
        return self.get_incident(alert_id)

    def escalate_to_l3(self, alert_id: str, *, analyst: str = "soc-analyst", reason: str = "") -> dict[str, Any] | None:
        inc = self.get_incident(alert_id)
        if not inc:
            return None
        now = _utc_now()
        sla_deadline = (now + timedelta(minutes=15)).isoformat()
        audit = list(inc["audit_log"])
        audit.append({
            "ts_utc": now.isoformat(),
            "actor": analyst,
            "action": "escalated_to_L3_war_room",
            "note": reason or "Manually escalated to L3 Critical War-Room (<15 min SLA).",
        })
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE incidents
                SET tier = 'L3', priority = 'P1', severity = 'Critical',
                    status = 'war_room_active', sla_deadline_utc = ?,
                    updated_utc = ?, audit_json = ?
                WHERE alert_id = ?
                """,
                (sla_deadline, now.isoformat(), json.dumps(audit, ensure_ascii=False), alert_id),
            )
        return self.get_incident(alert_id)
