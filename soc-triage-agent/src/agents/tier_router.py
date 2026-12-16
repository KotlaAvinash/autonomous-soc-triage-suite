"""Tiered SOC Executors: L1_AutoExecutor, L2_Investigator (HITL), L3_CrisisResponder (Immediate Page)."""

from __future__ import annotations

from typing import Any


def execute_tier_action(
    tier: str,
    alert_id: str,
    alert_type: str,
    priority: str,
    severity: str,
    sla: str,
    playbooks: list[dict[str, Any]],
) -> dict[str, Any]:
    """Produce tier-specific execution plan and HITL/escalation status."""
    pb_titles = [p["title"] for p in playbooks]

    if tier == "L1":
        return {
            "handler": "L1_AutoExecutor",
            "human_intervention_required": False,
            "status": "AUTO_RESOLVED_OR_ENRICHED",
            "sla": sla,
            "actions_taken": [
                "Enriched IP/hash/user against threat intel cache",
                "Logged triage verdict and rule correlation to audit trail",
                f"Attached L1 playbook reference: {pb_titles[0] if pb_titles else 'Standard L1 Triage'}",
            ],
            "hitl_prompt": None,
        }

    if tier == "L2":
        return {
            "handler": "L2_Investigator",
            "human_intervention_required": True,
            "status": "AWAITING_L2_HITL_APPROVAL",
            "sla": sla,
            "actions_taken": [
                "Correlated host/user timeline and MITRE ATT&CK technique",
                f"Prepared containment plan for {alert_type} ({priority}/{severity})",
            ],
            "hitl_prompt": (
                f"L2 Analyst Approval Required for {alert_id} ({priority} {severity} - {alert_type}): "
                "Approve host isolation / account disable / credential reset?"
            ),
        }

    # L3
    return {
        "handler": "L3_CrisisResponder",
        "human_intervention_required": True,
        "status": "IMMEDIATE_L3_WAR_ROOM_PAGED",
        "sla": sla,
        "actions_taken": [
            f"Paged L3 Threat Hunter, SOC Manager, and Incident Commander (SLA {sla})",
            "Opened dedicated crisis bridge / war-room channel",
            "Initiated volatile memory & forensic artifact preservation checklist",
        ],
        "hitl_prompt": (
            f"CRITICAL P1 ESCALATION ({alert_id}): {alert_type}. "
            "Immediate Incident Commander & CISO notification triggered."
        ),
    }
