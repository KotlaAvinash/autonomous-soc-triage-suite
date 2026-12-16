"""FastAPI REST Service, Stateful HITL Workflow & 3-Tier SOC Dashboard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from src.agents.pipeline import ARTIFACTS_DIR, SOCTriagePipeline
from src.api.incident_store import IncidentStore

app = FastAPI(title="Autonomous SOC Triage & Escalation Agent", version="2.0.0")
_pipeline: SOCTriagePipeline | None = None
_store: IncidentStore | None = None
_DASHBOARD_HTML = Path(__file__).resolve().parent / "dashboard.html"


def get_pipeline() -> SOCTriagePipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = SOCTriagePipeline(load_yara=True, load_sigma=True)
    return _pipeline


def get_store() -> IncidentStore:
    global _store
    if _store is None:
        _store = IncidentStore(ARTIFACTS_DIR / "incidents.db")
    return _store


class AlertRequest(BaseModel):
    alert_id: str = Field(default="INC-1001")
    source: str = Field(default="siem")
    rule_title: str = Field(default="")
    description: str = Field(default="")
    asset_criticality: str = Field(default="medium")
    tags: list[str] = Field(default_factory=list)
    host: str | None = None
    user: str | None = None
    artifact_text: str | None = None
    filename: str | None = None
    filepath: str | None = None
    log_event: dict[str, Any] | None = None


class ApproveRequest(BaseModel):
    action: str = Field(default="approve")  # approve | reject
    analyst: str = Field(default="soc-analyst")
    note: str = Field(default="")


class EscalateRequest(BaseModel):
    analyst: str = Field(default="soc-analyst")
    reason: str = Field(default="")


@app.get("/", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    if _DASHBOARD_HTML.is_file():
        return HTMLResponse(_DASHBOARD_HTML.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>SOC Triage Agent API Running</h1>")


@app.get("/health")
def health() -> dict[str, Any]:
    p = get_pipeline()
    return {
        "status": "ok",
        "yara_rule_files_loaded": p.yara_scanner.loaded_files if p.yara_scanner else 0,
        "sigma_rules_loaded": p.sigma_matcher.loaded_rules if p.sigma_matcher else 0,
        "playbooks_indexed": len(p.retriever.playbooks),
    }


@app.get("/stats")
def stats() -> dict[str, Any]:
    report_path = ARTIFACTS_DIR / "eval_report.json"
    if not report_path.exists():
        return {"error": "eval_report.json not found"}
    return json.loads(report_path.read_text(encoding="utf-8"))


@app.post("/triage")
def triage_alert(req: AlertRequest) -> dict[str, Any]:
    p = get_pipeline()
    raw = req.model_dump()
    result = p.triage(raw)
    saved = get_store().upsert_incident(raw, result)
    result["incident_status"] = saved.get("status")
    result["sla_deadline_utc"] = saved.get("sla_deadline_utc")
    return result


@app.get("/incidents")
def list_incidents(
    tier: str = Query(default=""),
    status: str = Query(default=""),
) -> dict[str, Any]:
    items = get_store().list_incidents(tier=tier, status=status)
    return {"count": len(items), "incidents": items}


@app.get("/incidents/{alert_id}")
def get_incident(alert_id: str) -> dict[str, Any]:
    inc = get_store().get_incident(alert_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


@app.post("/incidents/{alert_id}/approve")
def approve_incident(alert_id: str, req: ApproveRequest) -> dict[str, Any]:
    if req.action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="action must be 'approve' or 'reject'")
    updated = get_store().decide_hitl(alert_id, action=req.action, analyst=req.analyst, note=req.note)
    if not updated:
        raise HTTPException(status_code=404, detail="Incident not found")
    return updated


@app.post("/incidents/{alert_id}/escalate")
def escalate_incident(alert_id: str, req: EscalateRequest) -> dict[str, Any]:
    updated = get_store().escalate_to_l3(alert_id, analyst=req.analyst, reason=req.reason)
    if not updated:
        raise HTTPException(status_code=404, detail="Incident not found")
    return updated
