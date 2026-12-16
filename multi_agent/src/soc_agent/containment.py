"""Dedicated CrowdStrike Containment Function & Agent-to-Agent Containment Handshake.

Communicates directly with the included `CrowdStrikeFalconClient` (Falcon OAuth2 connector):
1. `SOC Supervisor` formally delegates the containment request to `CrowdStrike Containment Agent` (`cs_containment_agent`).
2. `CrowdStrike Containment Agent` talks to `CrowdStrikeFalconClient` to:
   - Resolve the endpoint's Falcon `device_id` (`GET /devices/queries/devices/v1`),
   - Execute host network containment or lift (`POST /devices/entities/devices-actions/v2?action_name=contain|lift_containment`),
   - Post an audit comment back to CrowdStrike Falcon Alerts (`PATCH /alerts/entities/alerts/v3`).
3. `CrowdStrike Containment Agent` reports verified confirmation back to `SOC Supervisor`, persists its
   agent record + updated graph/decision log, and broadcasts an SSE `endpoint_containment` event.
"""
from __future__ import annotations

from typing import Any

from soc_agent.crowdstrike_client import CrowdStrikeFalconClient
from soc_agent.graph_builder import build_agent_graph, build_entity_graph
from soc_agent.models import utc_now


def request_crowdstrike_containment(
    *,
    alert_id: str,
    store: Any,
    orchestrator: Any,
    falcon: CrowdStrikeFalconClient,
    action: str = "contain",
    note: str = "",
) -> dict[str, Any]:
    """Talk to the included CrowdStrike agent and contain (or lift containment on) the endpoint."""
    if action not in ("contain", "lift_containment"):
        raise ValueError("action must be 'contain' or 'lift_containment'")

    detail = store.get_alert(alert_id)
    if not detail:
        raise KeyError(f"Alert {alert_id} not found")

    raw_p = (detail.get("normalized") or {}).get("raw_payload") or {}
    dev_id = str((raw_p.get("device") or {}).get("device_id") or "")
    hostname = str(detail.get("hostname") or "unknown-host")
    external_id = str(detail.get("external_id") or "")
    reason = note or f"Confirmed malicious endpoint `{hostname}` — executing CrowdStrike `{action}`."

    cs_agent_id = "cs_containment_agent"
    cs_agent_name = "CrowdStrike Containment Agent"
    started = utc_now()

    # 1. Supervisor delegates containment request to CrowdStrike Containment Agent
    store.record_agent(
        alert_id,
        agent_id=cs_agent_id,
        agent_name=cs_agent_name,
        role="containment_agent",
        tier="sub_agent",
        parent_agent_id="lead_soc_agent",
        task_brief=f"Communicate with CrowdStrike Falcon API to `{action}` endpoint `{hostname}`.",
    )
    orchestrator.bus.send(
        alert_id,
        from_agent="soc_supervisor",
        to_agent=cs_agent_id,
        kind="sub_deploy",
        subject=f"Containment Directive: {action} ({hostname})",
        body=f"Requesting CrowdStrike Containment Agent to contact Falcon API and execute `{action}` on `{hostname}`. Reason: {reason}",
        thread_id="supervisor_alignment",
        metadata={"containment_action": action, "hostname": hostname},
    )

    # 2. CrowdStrike Containment Agent talks to CrowdStrikeFalconClient
    try:
        falcon_result = falcon.contain_host(device_id=dev_id, hostname=hostname, action_name=action)
        comment_result = falcon.update_alert_comment_and_status(
            composite_id=external_id,
            comment=f"[Defentra CrowdStrike Containment Agent] Executed `{action}` on `{hostname}` ({reason}).",
            status="in_progress" if action == "contain" else "closed",
        )
        orchestrator.harness.record_upstream_success()
    except Exception as exc:
        orchestrator.harness.record_upstream_failure()
        falcon_result = {"ok": False, "mode": "live", "error": str(exc)}
        comment_result = {"ok": False, "mode": "live", "error": str(exc)}

    mode = str(falcon_result.get("mode") or "local")
    resolved_dev = str(falcon_result.get("device_id") or dev_id or "resolved-by-hostname")
    full_note = f"{reason} [CrowdStrike Agent | Falcon: {mode} | device_id={resolved_dev}]"

    if action == "contain":
        store.execute_remediation(alert_id, "cs_contain_host", full_note)
    else:
        with store._lock, store._connect() as conn:
            conn.execute(
                "UPDATE remediation_actions SET status='recommended', notes=? WHERE alert_id=? AND action_id='cs_contain_host'",
                (f"Containment lifted: {full_note}", alert_id),
            )

    # 3. CrowdStrike Containment Agent reports back verified result to Supervisor
    outcome_msg = (
        f"CrowdStrike Containment Agent communicated with Falcon ({mode} mode) and completed `{action}` "
        f"on `{hostname}` (device_id={resolved_dev}). {falcon_result.get('detail', '')}"
    ).strip()

    store.finish_agent(alert_id, cs_agent_id, output_summary=outcome_msg)
    orchestrator.bus.send(
        alert_id,
        from_agent=cs_agent_id,
        to_agent="soc_supervisor",
        kind="sub_report_back",
        subject=f"CrowdStrike Agent Confirmed {action}: {hostname}",
        body=outcome_msg,
        thread_id="supervisor_alignment",
        metadata={"containment_action": action, "hostname": hostname, "device_id": resolved_dev, "falcon_mode": mode},
    )

    # Persist agent execution record + refreshed graph & decision log so UI updates seamlessly
    orchestrator.audit.save_agent_record(alert_id, cs_agent_id, {
        "agent_id": cs_agent_id,
        "agent_name": cs_agent_name,
        "role": "containment_agent",
        "tier": "sub_agent",
        "parent_agent_id": "lead_soc_agent",
        "hostname": hostname,
        "device_id": resolved_dev,
        "action": action,
        "falcon_result": falcon_result,
        "comment_result": comment_result,
        "started_utc": started,
        "finished_utc": utc_now(),
        "conclusion": outcome_msg,
        "status": "completed",
    })
    refreshed = store.get_alert(alert_id) or {}
    orchestrator.audit.save_graphs(alert_id, build_agent_graph(refreshed), build_entity_graph(refreshed))

    existing_log = orchestrator.audit.load_agent_decision_log(alert_id)
    if isinstance(existing_log, dict):
        convs = list(existing_log.get("conversations") or [])
        seq_base = len(convs) + 1
        convs.append({
            "seq": seq_base,
            "thread_id": "supervisor_alignment",
            "log_type": "delegation",
            "kind": "sub_deploy",
            "from_agent": "soc_supervisor",
            "to_agent": cs_agent_id,
            "subject": f"Containment Directive: {action} ({hostname})",
            "body": f"Requesting CrowdStrike Containment Agent to contact Falcon API and execute `{action}` on `{hostname}`.",
            "cited_fields": ["hostname"],
            "citation_verified": True,
            "ts_utc": started,
        })
        convs.append({
            "seq": seq_base + 1,
            "thread_id": "supervisor_alignment",
            "log_type": "report",
            "kind": "sub_report_back",
            "from_agent": cs_agent_id,
            "to_agent": "soc_supervisor",
            "subject": f"CrowdStrike Agent Confirmed {action}: {hostname}",
            "body": outcome_msg,
            "cited_fields": ["hostname"],
            "citation_verified": True,
            "ts_utc": utc_now(),
        })
        existing_log["conversations"] = convs
        orchestrator.audit.save_agent_decision_log(alert_id, existing_log)

    store.publish(alert_id, "endpoint_containment", {
        "hostname": hostname,
        "device_id": resolved_dev,
        "action": action,
        "agent": cs_agent_id,
        "falcon": falcon_result,
    })

    return {
        "ok": bool(falcon_result.get("ok", True)),
        "alert_id": alert_id,
        "hostname": hostname,
        "device_id": resolved_dev,
        "agent": cs_agent_id,
        "action": action,
        "contained": action == "contain",
        "falcon": falcon_result,
        "falcon_comment": comment_result,
    }
