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
    # Verify proper domain sub-agent mapping across all 3 Core SOC Leads
    node_parents = {n["id"]: n["parent_id"] for n in ag["nodes"]}
    assert node_parents["sub_payload_decoder"] == "lead_soc_agent"
    assert node_parents["sub_process_tree"] == "lead_soc_agent"
    assert node_parents["sub_threat_intel"] == "triage_lead"
    assert node_parents["sub_identity_impact"] == "fp_lead"
    assert node_parents["sub_priv_esc"] == "fp_lead"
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


def test_endpoint_containment_and_lift_api(tmp_path: Path) -> None:
    import json
    import threading
    import urllib.request
    from soc_agent.server import start_server

    srv = start_server(tmp_path / "data", Path(__file__).resolve().parents[1] / "web", port=0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        crit = normalize_crowdstrike_alert(sample_crowdstrike_alerts()[0])
        srv.orchestrator.run_sync(crit)
        aid = crit.alert_id

        # Trigger endpoint containment on confirmed malicious alert
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/alerts/{aid}/contain",
            data=json.dumps({"action": "contain", "note": "Isolate compromised host"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        assert body["ok"] is True and body["contained"] is True

        # Lift containment
        req2 = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/alerts/{aid}/contain",
            data=json.dumps({"action": "lift_containment", "note": "Cleared after IR"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req2, timeout=5) as resp2:
            body2 = json.loads(resp2.read().decode("utf-8"))
        assert body2["ok"] is True and body2["contained"] is False
        assert body2["agent"] == "cs_containment_agent"
    finally:
        srv.shutdown()
        srv.server_close()


def test_anti_exhaustion_harness_dedup_budget_and_circuit_breaker() -> None:
    from soc_agent.harness import AgentExecutionHarness

    h = AgentExecutionHarness(dedup_window_s=600, max_llm_calls_per_hour=2, circuit_failure_threshold=2, circuit_cooldown_s=60)

    # 1. Alert-storm deduplication saves redundant runs
    d1 = h.check_deduplicate(hostname="FIN-01", title="LSASS Dump", process_name="powershell.exe", alert_id="A1")
    d2 = h.check_deduplicate(hostname="FIN-01", title="LSASS Dump", process_name="powershell.exe", alert_id="A2")
    assert d1["deduplicated"] is False
    assert d2["deduplicated"] is True and d2["existing_alert_id"] == "A1" and d2["occurrences"] == 2

    # 2. Hourly AI budget cap prevents exhaustion and falls back to deterministic mode
    assert h.can_use_external_ai()[0] is True
    assert h.can_use_external_ai()[0] is True
    ok3, reason3 = h.can_use_external_ai()
    assert ok3 is False and "budget" in reason3

    # 3. Circuit breaker opens after consecutive upstream failures
    assert h.record_upstream_failure() == "CLOSED"
    assert h.record_upstream_failure() == "OPEN"
    assert h.circuit_state() == "OPEN"
    h.record_upstream_success()
    assert h.circuit_state() == "CLOSED"


def test_self_evolving_soc_engine_learns_and_enforces_critical_safety_lock(tmp_path: Path) -> None:
    from soc_agent.evolution import SelfEvolvingSOCEngine

    evo = SelfEvolvingSOCEngine(tmp_path / "data", min_confirmations=2)
    samples = sample_crowdstrike_alerts()
    fp_alert = normalize_crowdstrike_alert(samples[2])
    crit_alert = normalize_crowdstrike_alert(samples[0])

    fp_detail = {"alert_id": "A-FP-1", "title": fp_alert.title, "tactic": fp_alert.tactic, "technique_id": fp_alert.technique_id, "normalized": fp_alert.to_dict()}
    r1 = evo.record_outcome(alert_detail=fp_detail, verified_verdict="False Positive", effective_solution="Auto-close SCCM patch")
    assert r1["promoted_rule"] is None  # Needs 2 confirmations
    r2 = evo.record_outcome(alert_detail={**fp_detail, "alert_id": "A-FP-2"}, verified_verdict="False Positive", effective_solution="Auto-close SCCM patch")
    assert r2["promoted_rule"] is not None
    rule_id = r2["promoted_rule"]["rule_id"]
    assert r2["promoted_rule"]["kind"] == "learned_benign_baseline"

    # Matching future alert picks up the learned rule
    matches = evo.match_learned_patterns(fp_alert)
    assert len(matches) == 1 and matches[0]["rule_id"] == rule_id

    # Critical Safety Lock: attempting to teach a False Positive on LSASS/Mimikatz is blocked!
    crit_detail = {"alert_id": "A-CRIT-1", "title": crit_alert.title, "tactic": crit_alert.tactic, "technique_id": crit_alert.technique_id, "normalized": crit_alert.to_dict()}
    rc = evo.record_outcome(alert_detail=crit_detail, verified_verdict="False Positive", effective_solution="Bad suppression")
    assert rc["critical_safety_blocked"] is True
    assert rc["promoted_rule"] is None

    # 1-click rollback cleanly disables the learned rule
    rolled = evo.rollback_rule(rule_id, reason="Test rollback")
    assert rolled is not None and rolled["active"] is False
    assert evo.match_learned_patterns(fp_alert) == []
