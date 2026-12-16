"""Unit & integration tests for SOC Triage Pipeline, YARA/Sigma integration, and L1/L2/L3 guardrails."""

from __future__ import annotations

from fastapi.testclient import TestClient
from src.api.server import app, get_pipeline


def test_l3_critical_guardrail_never_routes_to_l1() -> None:
    p = get_pipeline()
    res = p.triage(
        {
            "alert_id": "TEST-P1",
            "source": "edr",
            "rule_title": "Ransomware Shadow Copy Deletion and Mimikatz LSASS Dump",
            "description": "Active ransomware encryption and credential theft on domain controller.",
            "asset_criticality": "critical",
            "tags": ["attack.t1003.001", "attack.t1486"],
        }
    )
    assert res["classification"]["priority"] == "P1"
    assert res["classification"]["severity"] == "Critical"
    assert res["routing"]["escalate_to"] == "L3"
    assert res["execution"]["handler"] == "L3_CrisisResponder"
    assert res["execution"]["human_intervention_required"] is True
    assert len(res["matched_playbooks"]) > 0


def test_l2_hitl_approval_for_high_severity() -> None:
    p = get_pipeline()
    res = p.triage(
        {
            "alert_id": "TEST-P2",
            "source": "sigma",
            "rule_title": "Encoded PowerShell Execution via Scheduled Task",
            "description": "powershell.exe -EncodedCommand spawned from scheduled task on HR-LAPTOP-09.",
            "asset_criticality": "medium",
            "tags": ["attack.t1059.001", "attack.t1053"],
        }
    )
    assert res["routing"]["escalate_to"] in ("L2", "L3")
    assert res["execution"]["human_intervention_required"] is True


def test_l1_autonomous_for_low_benign_scan() -> None:
    p = get_pipeline()
    res = p.triage(
        {
            "alert_id": "TEST-P4",
            "source": "firewall",
            "rule_title": "Informational External Port Scan Blocked",
            "description": "Single blocked TCP SYN scan from external scanner IP.",
            "asset_criticality": "low",
        }
    )
    assert res["routing"]["escalate_to"] in ("L1", "L2")
    assert res["classification"]["priority"] in ("P3", "P4")


def test_fastapi_endpoints() -> None:
    client = TestClient(app)
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["playbooks_indexed"] > 0

    r = client.post(
        "/triage",
        json={
            "alert_id": "API-001",
            "source": "elastic",
            "rule_title": "Suspicious Cobalt Strike Beacon Activity",
            "description": "Outbound C2 beacon detected to external IP.",
            "asset_criticality": "high",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["routing"]["escalate_to"] == "L3"
    assert body["classification"]["priority"] == "P1"


def test_yara_external_vars_and_pysigma_correlation() -> None:
    p = get_pipeline()
    assert p.yara_scanner is not None
    # With external variables supplied, far more than the old 200-file cap compile cleanly
    assert p.yara_scanner.loaded_files >= 500

    assert p.sigma_matcher is not None
    assert p.sigma_matcher.loaded_rules >= 200

    # Structured Windows log event matching via pySigma
    res = p.triage(
        {
            "alert_id": "TEST-SIGMA-001",
            "source": "windows",
            "rule_title": "Suspicious PowerShell EncodedCommand",
            "description": "PowerShell download cradle",
            "asset_criticality": "high",
            "log_event": {
                "product": "windows",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -nop -w hidden -EncodedCommand SQBFAFgA",
            },
        }
    )
    assert isinstance(res["sigma_matches"], list)
    assert res["routing"]["escalate_to"] in ("L2", "L3")


def test_hitl_approval_escalation_and_dashboard_ui() -> None:
    client = TestClient(app)

    # Dashboard HTML loads
    ui = client.get("/")
    assert ui.status_code == 200
    assert "L2 · HITL Approval Queue" in ui.text
    assert "L3 · Critical War-Room" in ui.text

    # Triage an L2 alert -> persisted as pending_hitl
    r = client.post(
        "/triage",
        json={
            "alert_id": "HITL-TEST-002",
            "source": "sigma",
            "rule_title": "Encoded PowerShell Execution via Scheduled Task",
            "description": "powershell.exe -EncodedCommand spawned from scheduled task on HR-LAPTOP-09.",
            "asset_criticality": "medium",
            "host": "HR-LAPTOP-09",
            "tags": ["attack.t1059.001", "attack.t1053"],
        },
    )
    assert r.status_code == 200

    # List incidents
    lst = client.get("/incidents")
    assert lst.status_code == 200
    assert any(i["alert_id"] == "HITL-TEST-002" for i in lst.json()["incidents"])

    # Approve HITL containment
    ap = client.post(
        "/incidents/HITL-TEST-002/approve",
        json={"action": "approve", "analyst": "tier2-lead", "note": "Verified malicious; isolate host"},
    )
    assert ap.status_code == 200
    assert ap.json()["status"] == "approved_executed"

    # Escalate to L3 War-Room (<15m SLA)
    esc = client.post(
        "/incidents/HITL-TEST-002/escalate",
        json={"analyst": "soc-mgr", "reason": "Lateral movement observed"},
    )
    assert esc.status_code == 200
    assert esc.json()["tier"] == "L3"
    assert esc.json()["priority"] == "P1"
    assert esc.json()["status"] == "war_room_active"
