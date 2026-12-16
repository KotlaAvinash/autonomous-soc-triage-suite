"""End-to-end tests for Autonomous Agentic SOC Platform."""
from __future__ import annotations

from pathlib import Path

from soc_agent.models import normalize_crowdstrike_alert, sample_crowdstrike_alerts
from soc_agent.orchestrator import SOCOrchestrator
from soc_agent.store import SOCStore


def test_crowdstrike_dynamic_triage_segregation_fp_validation_and_reports(tmp_path: Path) -> None:
    store = SOCStore(tmp_path / "data")
    orch = SOCOrchestrator(store)
    samples = sample_crowdstrike_alerts()

    results = [orch.run_sync(normalize_crowdstrike_alert(s)) for s in samples]
    assert len(results) == 3

    # 1. Critical LSASS Credential Dump -> category=credential_access -> dynamic scaling (4 Core + 7 Sub-Agents = 11 total)
    r_crit = results[0]
    assert r_crit["tier"] == "L3"
    assert r_crit["priority"] == "P1"
    assert r_crit["severity"] == "critical"
    assert r_crit["verdict"] == "True Positive"
    assert r_crit["deployment_plan"]["alert_category"] == "credential_access"
    assert r_crit["deployment_plan"]["sub_agent_count"] >= 6
    assert len(r_crit["agents"]) == 4 + r_crit["deployment_plan"]["sub_agent_count"]
    msg_kinds = {m["kind"] for m in r_crit["messages"]}
    assert {"roundtable_discuss", "sub_deploy", "sub_discuss", "sub_report_back", "lead_report_back", "supervisor_question", "lead_answer", "team_alignment"} <= msg_kinds
    assert any(a["action_id"] == "cs_contain_host" for a in r_crit["remediation_actions"])
    assert (store.reports_dir / r_crit["alert_id"] / f"{r_crit['alert_id']}_report.docx").is_file()
    assert (store.reports_dir / r_crit["alert_id"] / f"{r_crit['alert_id']}_report.pdf").is_file()
    assert (store.logs_dir / f"{r_crit['alert_id']}.jsonl").is_file()

    # 2. High Scheduled Task Persistence -> category=persistence_c2 -> dynamic scaling (4 Core + 4 Sub-Agents = 8 total)
    r_high = results[1]
    assert r_high["tier"] == "L2"
    assert r_high["priority"] == "P2"
    assert r_high["verdict"] == "True Positive"
    assert r_high["deployment_plan"]["alert_category"] == "persistence_c2"
    assert r_high["deployment_plan"]["sub_agent_count"] >= 3
    assert len(r_high["agents"]) < len(r_crit["agents"])  # Strictly scales with severity & triggers

    # 3. Signed SCCM IT Patch Script -> category=benign_it_automation -> dynamic lean 3 Core Team ONLY (0 Sub-Agents)
    r_fp = results[2]
    assert r_fp["tier"] == "L1"
    assert r_fp["priority"] == "P4"
    assert r_fp["verdict"] in ("False Positive", "Benign Positive")
    assert r_fp["deployment_plan"]["alert_category"] == "benign_it_automation"
    assert r_fp["deployment_plan"]["sub_agent_count"] == 0
    assert len(r_fp["agents"]) == 3
    assert any(a["action_id"] == "fp_exclusion" for a in r_fp["remediation_actions"])

    # 4. Falcon OAuth2 Client safe fallback when unconfigured
    from soc_agent.crowdstrike_client import CrowdStrikeFalconClient
    fc = CrowdStrikeFalconClient(tmp_path / "falcon_cfg.json")
    assert not fc.is_configured
    sim = fc.contain_host(hostname="FIN-WKS-042")
    assert sim["ok"] is True and sim["mode"] == "simulated"

    # 5. Structured Per-Alert Audit Logs, Comm Bus Threads, & Dual Graphs
    ad = orch.audit.alert_dir(r_crit["alert_id"])
    assert (ad / "raw_crowdstrike_alert.json").is_file()
    assert (ad / "normalized_alert.json").is_file()
    assert (ad / "deployment_plan.json").is_file()
    assert (ad / "agent_comms.jsonl").is_file()
    assert (ad / "alignment_record.json").is_file()
    assert (ad / "agent_decision_log.json").is_file()
    assert (ad / "graph.json").is_file()
    assert (ad / "entity_graph.json").is_file()
    assert (ad / "agents" / "sub_payload_decoder.json").is_file()

    dlog = orch.audit.load_agent_decision_log(r_crit["alert_id"])
    assert dlog is not None
    assert len(dlog["conclusion_path"]) == 5
    assert len(dlog["delegated_tasks"]) == len(r_crit["agents"])
    assert len(dlog["conversations"]) >= 18
    assert dlog["dynamic_roster"]["total_agents"] == len(r_crit["agents"])

    from soc_agent.graph_builder import build_agent_graph, build_entity_graph
    ag = build_agent_graph(r_crit)
    eg = build_entity_graph(r_crit)
    assert ag["summary"]["total_agents"] == len(r_crit["agents"])
    assert ag["summary"]["sub_agents_deployed"] == r_crit["deployment_plan"]["sub_agent_count"]
    assert ag["summary"]["all_citations_verified"] is True
    assert any(n["cited_fields"] for n in ag["nodes"])
    assert all(n["citation_verified"] is True for n in ag["nodes"])
    assert all(e["citation_verified"] is True for e in ag["edges"])
    assert eg["summary"]["nodes"] >= 5 and eg["summary"]["edges"] >= 4
    assert store.execute_remediation(r_crit["alert_id"], "cs_contain_host", "Unit test containment")
    updated = store.get_alert(r_crit["alert_id"])
    assert any(a["action_id"] == "cs_contain_host" and a["status"] == "executed" for a in updated["remediation_actions"])


def test_citation_guard_rejects_hallucinated_iocs() -> None:
    from soc_agent.citation_guard import verify_agent_claim

    alert = normalize_crowdstrike_alert(sample_crowdstrike_alerts()[0])

    # Grounded claim using real telemetry passes
    ok = verify_agent_claim(
        alert,
        f"Host {alert.hostname} executed {alert.process_name} under {alert.username}.",
        claimed_fields=["hostname", "process_name", "username", "command_line"],
    )
    assert ok["verified"] is True
    assert "hostname" in ok["cited_fields"]
    assert ok["ungrounded_tokens"] == []

    # Fabricated IP & fabricated SHA-256 hash are caught and rejected
    fake_sha = "a" * 64
    bad = verify_agent_claim(
        alert,
        f"Beaconed to 9.9.9.9 with payload {fake_sha}.",
        claimed_fields=["hostname"],
    )
    assert bad["verified"] is False
    assert "ip:9.9.9.9" in bad["ungrounded_tokens"]
    assert f"sha256:{fake_sha}" in bad["ungrounded_tokens"]
