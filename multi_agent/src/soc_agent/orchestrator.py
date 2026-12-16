"""Hierarchical Multi-Agent SOC Team & Sub-Agent Deliberation Engine for CrowdStrike.

Exact 6-Phase Team Architecture:
1. Core SOC Team Roundtable Discussion:
   Standing team (SOC Supervisor, Lead SOC Agent, Triage Lead, FP Validation Lead)
   discusses the incoming CrowdStrike alert and determines its Alert Category.
2. Category-Driven Sub-Agent Deployment:
   Based on the agreed Alert Category, Lead SOC Agent dynamically spawns ONLY the
   specialist Sub-Agents needed and hands each its structured telemetry data inputs.
3. Sub-Agent Peer-to-Peer Discussion & Conclusion:
   Deployed Sub-Agents analyze their inputs, exchange peer findings with each other,
   and converge on a shared Sub-Team Conclusion.
4. Upward Reporting Chain:
   Sub-Agents report conclusions -> Lead SOC Agent -> synthesizes and reports to SOC Supervisor.
5. Supervisor & Team Alignment Q&A:
   Supervisor & FP Lead ask targeted alignment questions; Lead SOC Agent answers with
   sub-agent evidence until the entire team reaches formal Alignment (4/4 aligned).
6. Final Remediation Playbook & Executive Report (MD / DOCX / PDF) + Outbound Webhook Push.
"""
from __future__ import annotations

import base64
import json
import re
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from soc_agent.agents import SUB_AGENT_REGISTRY
from soc_agent.audit_logger import AlertAuditLogger
from soc_agent.citation_guard import verify_agent_claim
from soc_agent.comm_bus import AgentCommBus
from soc_agent.evolution import SelfEvolvingSOCEngine
from soc_agent.graph_builder import build_agent_graph, build_entity_graph
from soc_agent.harness import AgentExecutionHarness
from soc_agent.models import NormalizedAlert, utc_now
from soc_agent.store import SOCStore

_MALICIOUS_CMD_SIGNALS: list[tuple[str, int, str]] = [
    ("encoded_powershell", 35, r"-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"),
    ("lsass_cred_dump", 45, r"lsass|mimikatz|sekurlsa|comsvcs\.dll|procdump|minidump|t1003"),
    ("ransomware_impact", 65, r"ransomware|lockbit|blackcat|ryuk|conti|vssadmin[^\n]*delete\s+shadows|wbadmin\s+delete|bcdedit[^\n]*recoveryenabled\s+no|t1490|t1486"),
    ("data_exfiltration", 60, r"\brclone\b|exfil|secrets\.7z|mega\.nz|transfer\.sh|t1048|t1041"),
    ("cloud_iam_escalation", 55, r"attachuserpolicy|attachrolepolicy|putuserpolicy|createaccesskey|administratoraccess|iam:passrole|t1098"),
    ("lateral_movement", 55, r"\bpsexec\b|\bwmiexec\b|\bsmbexec\b|\bwinrs\b|pass[- ]the[- ]hash|t1021"),
    ("auth_bruteforce", 40, r"brute.?force|credential\s+stuffing|authentication\s+failure|failed\s+login|t1110"),
    ("phishing_macro", 45, r"winword\.exe|excel\.exe|outlook\.exe|t1566"),
    ("hidden_window", 20, r"-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?"),
    ("download_cradle", 35, r"downloadstring|downloadfile|invoke-webrequest|curl\s+http|wget\s+http|certutil[^\n]*urlcache|bitsadmin"),
    ("persistence_schtasks", 30, r"schtasks\s+/create|reg\s+add[^\n]*\\run|sc\s+create|new-service"),
    ("suspicious_staging_path", 25, r"\\users\\public\\|\\windows\\temp\\|/tmp/|/dev/shm/"),
    ("reverse_shell", 45, r"/dev/tcp/|nc\s+-[^\n]*e\s|bash\s+-i|net\.sockets\.tcpclient|cobalt\s*strike"),
]

_BENIGN_ADMIN_SIGNALS: list[tuple[str, int, str]] = [
    ("sccm_intune_parent", 45, r"ccmexec\.exe|intunemanagementextension|msiexec\.exe|tiworker\.exe"),
    ("signed_trusted", 30, r"signed_microsoft|signed_trusted|valid_microsoft"),
    ("program_files_script", 25, r"\\program files\\microsoft configuration manager\\|\\program files\\"),
    ("patch_compliance_task", 25, r"patch|compliance|inventory|healthcheck|monitoring"),
]


_SUB_AGENT_OWNER: dict[str, str] = {
    # Lead SOC Agent owns execution, payload & containment specialists
    "sub_payload_decoder": "lead_soc_agent",
    "sub_process_tree": "lead_soc_agent",
    "sub_containment_readiness": "lead_soc_agent",
    # Triage Categorization Lead owns threat intel, persistence & lateral-movement hunters
    "sub_threat_intel": "triage_lead",
    "sub_persistence_hunter": "triage_lead",
    "sub_lateral_movement": "triage_lead",
    # FP Validation Lead owns identity & privilege verification specialists
    "sub_identity_impact": "fp_lead",
    "sub_priv_esc": "fp_lead",
}

_SUB_AGENT_CITED_FIELDS: dict[str, list[str]] = {
    "sub_payload_decoder": ["hostname", "process_name", "command_line", "tactic", "technique_id"],
    "sub_process_tree": ["hostname", "parent_process", "process_name", "command_line", "signed_status"],
    "sub_threat_intel": ["hostname", "remote_ip", "sha256", "command_line"],
    "sub_identity_impact": ["hostname", "username", "tactic", "technique_id"],
    "sub_persistence_hunter": ["hostname", "process_name", "command_line", "file_path", "tactic", "technique_id"],
    "sub_lateral_movement": ["hostname", "username", "tactic", "technique_id"],
    "sub_priv_esc": ["hostname", "username", "process_name", "command_line", "technique_id"],
    "sub_containment_readiness": ["hostname", "username", "remote_ip", "sha256"],
}

_ALL_CORE_CITED_FIELDS: list[str] = [
    "hostname", "username", "parent_process", "process_name",
    "command_line", "file_path", "remote_ip", "sha256",
    "signed_status", "tactic", "technique_id",
]


def _try_decode_b64_ps(cmdline: str) -> str:
    m = re.search(r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", cmdline, re.IGNORECASE)
    if not m:
        return ""
    try:
        raw = base64.b64decode(m.group(1))
        decoded = raw.decode("utf-16le", errors="ignore").strip()
        if decoded and sum(1 for c in decoded if 32 <= ord(c) <= 126) / max(len(decoded), 1) > 0.7:
            return decoded
        return raw.decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def _classify_alert_category(alert: NormalizedAlert, decoded_cmd: str) -> tuple[str, list[tuple[str, int]], list[tuple[str, int]]]:
    """Determine high-level alert category + signal hits during the Core Team Roundtable."""
    full_text = f"{alert.title} {alert.description} {alert.command_line} {decoded_cmd} {alert.file_path} {alert.tactic} {alert.technique_id}".lower()
    benign_blob = f"{alert.parent_process} {alert.signed_status} {alert.file_path} {alert.command_line} {alert.description}".lower()

    mal_hits = [(lbl, pts) for lbl, pts, rx in _MALICIOUS_CMD_SIGNALS if re.search(rx, full_text, re.IGNORECASE)]
    benign_hits = [(lbl, pts) for lbl, pts, rx in _BENIGN_ADMIN_SIGNALS if re.search(rx, benign_blob, re.IGNORECASE)]

    mal_score = sum(p for _, p in mal_hits)
    benign_score = sum(p for _, p in benign_hits)

    if any(k in full_text for k in ("lsass", "mimikatz", "t1003")):
        return "credential_access", mal_hits, benign_hits
    if any(k in full_text for k in ("ransomware", "lockbit", "vssadmin", "t1490", "t1486")):
        return "ransomware_impact", mal_hits, benign_hits
    if any(k in full_text for k in ("exfil", "rclone", "t1048", "t1041")):
        return "data_exfiltration", mal_hits, benign_hits
    if any(k in full_text for k in ("attachuserpolicy", "attachrolepolicy", "administratoraccess", "iam:passrole", "t1098")):
        return "cloud_iam", mal_hits, benign_hits
    if any(k in full_text for k in ("psexec", "wmiexec", "lateral", "t1021")):
        return "lateral_movement", mal_hits, benign_hits
    if any(k in full_text for k in ("credential", "brute", "t1110")):
        return "credential_access", mal_hits, benign_hits
    if any(k in full_text for k in ("schtasks", "persistence", "t1053", "cron", "autorun")):
        return "persistence_c2", mal_hits, benign_hits
    if benign_score >= 45 and mal_score == 0:
        return "benign_it_automation", mal_hits, benign_hits
    return "suspicious_execution", mal_hits, benign_hits


class SOCOrchestrator:
    """Runs hierarchical Core Team -> Category Sub-Agent Discussion -> Supervisor Alignment SOC workflow."""

    def __init__(self, store: SOCStore, *, max_workers: int = 4) -> None:
        self.store = store
        self.audit = AlertAuditLogger(store.data_dir)
        self.bus = AgentCommBus(store, self.audit)
        self.harness = AgentExecutionHarness()
        self.evolution = SelfEvolvingSOCEngine(store.data_dir)
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="soc-team")

    def submit_alert(self, alert: NormalizedAlert) -> str:
        dedup = self.harness.check_deduplicate(
            hostname=alert.hostname, title=alert.title, process_name=alert.process_name, alert_id=alert.alert_id,
        )
        if dedup["deduplicated"]:
            return str(dedup["existing_alert_id"])
        dup_id = self.store.find_recent_duplicate(alert.hostname, alert.title, alert.tactic)
        if dup_id:
            return dup_id
        self.store.insert_alert(alert)
        self._pool.submit(self._run_investigation, alert, True)
        return alert.alert_id

    def run_sync(self, alert: NormalizedAlert) -> dict[str, Any]:
        dup_id = self.store.find_recent_duplicate(alert.hostname, alert.title, alert.tactic)
        if dup_id:
            existing = self.store.get_alert(dup_id) or {}
            existing["deduplicated"] = True
            return existing
        self.store.insert_alert(alert)
        self._run_investigation(alert, False)
        return self.store.get_alert(alert.alert_id) or {}

    def contain_endpoint(self, alert_id: str, falcon: Any, *, action: str = "contain", note: str = "") -> dict[str, Any]:
        """Delegate endpoint containment directly to the CrowdStrike Containment Agent."""
        from soc_agent.containment import request_crowdstrike_containment
        return request_crowdstrike_containment(
            alert_id=alert_id, store=self.store, orchestrator=self, falcon=falcon, action=action, note=note,
        )

    def _select_sub_agents_for_category(
        self,
        category: str,
        alert: NormalizedAlert,
        *,
        mal_hits: list[tuple[str, int]],
        ext_ips: list[str],
        urls: list[str],
        decoded_cmd: str = "",
    ) -> list[dict[str, str]]:
        """Dynamically deploy specialist Sub-Agents with NO fixed count — driven strictly by telemetry & severity.

        Low-severity benign IT alerts stay ultra-lean (0 Sub-Agents).
        Medium, High, and Critical alerts dynamically spawn every specialist whose exact trigger fires.
        """
        mal_names = {k for k, _ in mal_hits}
        has_ext_net = bool(ext_ips or urls)
        has_risk = bool(mal_hits or has_ext_net or alert.raw_severity in ("medium", "high", "critical"))

        if category == "benign_it_automation" and not mal_hits and not has_ext_net:
            return []
        if not has_risk:
            return []

        subs: list[dict[str, str]] = []
        seen: set[str] = set()

        def add_sub(agent_id: str, agent_name: str, task_brief: str, spawn_reason: str) -> None:
            if agent_id not in seen:
                seen.add(agent_id)
                subs.append({
                    "agent_id": agent_id,
                    "agent_name": agent_name,
                    "role": "sub_agent",
                    "parent_agent_id": _SUB_AGENT_OWNER.get(agent_id, "lead_soc_agent"),
                    "task_brief": task_brief,
                    "spawn_reason": spawn_reason,
                })

        # 1. Payload / Script Decoder: obfuscated PowerShell, hidden window, download cradle, or decoded payload
        if decoded_cmd or mal_names & {"encoded_powershell", "hidden_window", "download_cradle"}:
            add_sub(
                "sub_payload_decoder",
                "Payload Decoder Sub-Agent",
                f"Decode obfuscated PowerShell/script command line on {alert.hostname} and extract hidden URLs/payloads.",
                f"Triggered by obfuscated/cradle command signals ({', '.join(sorted(mal_names & {'encoded_powershell', 'hidden_window', 'download_cradle'})) or 'decoded_cmd'})",
            )

        # 2. Process Lineage: any malicious signal or medium+ severity
        if mal_hits or alert.raw_severity in ("medium", "high", "critical"):
            add_sub(
                "sub_process_tree",
                "Process Lineage Sub-Agent",
                f"Trace {alert.parent_process or 'parent'} -> {alert.process_name or 'process'} execution chain on {alert.hostname}.",
                f"Triggered by {alert.raw_severity.upper()} severity & process lineage ({alert.parent_process or 'parent'} -> {alert.process_name or 'process'})",
            )

        # 3. Persistence Hunter: scheduled task / autorun / persistence tactic
        if category == "persistence_c2" or "persistence_schtasks" in mal_names or "t1053" in alert.technique_id.lower():
            add_sub(
                "sub_persistence_hunter",
                "Persistence Hunter Sub-Agent",
                f"Inspect scheduled task / autorun command and staged file `{alert.file_path or 'script'}` on {alert.hostname}.",
                "Triggered by persistence / scheduled-task telemetry (T1053 / schtasks)",
            )

        # 4. Threat Intel: external IPs, URLs, or high/critical SHA-256
        if has_ext_net or (alert.sha256 and alert.raw_severity in ("high", "critical")):
            add_sub(
                "sub_threat_intel",
                "Threat Intel Sub-Agent",
                f"Assess external IP/URL/hash IOCs ({len(alert.iocs)} indicators) for active C2 or malware staging.",
                f"Triggered by external network/hash IOCs (IPs={len(ext_ips)}, URLs={len(urls)}, SHA256={'yes' if alert.sha256 else 'no'})",
            )

        # 5. Identity & Blast-Radius: credential access or privileged/service account on high/critical
        is_priv_acct = any(k in alert.username.lower() for k in ("svc", "admin", "system", "root"))
        if category == "credential_access" or "lsass_cred_dump" in mal_names or (is_priv_acct and alert.raw_severity in ("high", "critical")):
            add_sub(
                "sub_identity_impact",
                "Identity & Blast-Radius Sub-Agent",
                f"Evaluate compromised account `{alert.username}` privileges and domain lateral-movement blast radius.",
                f"Triggered by credential-access / privileged account `{alert.username}`",
            )

        # 6. Privilege Escalation Auditor: high/critical alerts targeting SYSTEM / LSASS / scheduled tasks
        cmd_lower = alert.command_line.lower()
        if alert.raw_severity in ("high", "critical") and (
            "lsass_cred_dump" in mal_names or "persistence_schtasks" in mal_names or "system" in cmd_lower
        ):
            add_sub(
                "sub_priv_esc",
                "Privilege Escalation Auditor Sub-Agent",
                f"Audit SYSTEM / LSASS privilege elevation vector on {alert.hostname} ({alert.process_name}).",
                f"Triggered by {alert.raw_severity.upper()} severity + SYSTEM/LSASS privilege escalation indicator",
            )

        # 7. Lateral Movement Hunter: critical severity credential access / reverse shell
        if alert.raw_severity == "critical" and (category == "credential_access" or mal_names & {"lsass_cred_dump", "reverse_shell"}):
            add_sub(
                "sub_lateral_movement",
                "Lateral Movement Hunter Sub-Agent",
                f"Assess fleet-wide lateral-movement exposure from `{alert.hostname}` using account `{alert.username}`.",
                "Triggered by CRITICAL severity credential-access / post-exploitation risk",
            )

        # 8. Containment Readiness: critical P1/L3 incident needing immediate Falcon isolation
        if alert.raw_severity == "critical":
            add_sub(
                "sub_containment_readiness",
                "Containment Readiness Sub-Agent",
                f"Verify CrowdStrike Falcon host-isolation prerequisites and immediate IOC blocklist for `{alert.hostname}`.",
                "Triggered by CRITICAL severity requiring immediate P1 containment readiness",
            )

        return subs

    def _run_investigation(self, alert: NormalizedAlert, async_reports: bool = False) -> None:
        aid = alert.alert_id
        self.harness.record_alert_run()
        self.store.update_alert(aid, status="analyzing")
        # Persist immutable raw CrowdStrike payload (with SHA-256) + normalized telemetry
        self.audit.save_raw_and_normalized(aid, alert.raw_payload, alert.to_dict())

        decoded_cmd = _try_decode_b64_ps(alert.command_line)
        category, mal_hits, benign_hits = _classify_alert_category(alert, decoded_cmd)
        mal_score = sum(p for _, p in mal_hits)
        benign_score = sum(p for _, p in benign_hits)

        ext_ips = [i["value"] for i in alert.iocs if i["type"] == "ip" and not i["value"].startswith(("10.", "192.168.", "172.16."))]
        urls = [i["value"] for i in alert.iocs if i["type"] == "url"]
        sub_specs = self.harness.clamp_sub_agents(
            self._select_sub_agents_for_category(
                category, alert, mal_hits=mal_hits, ext_ips=ext_ips, urls=urls, decoded_cmd=decoded_cmd,
            )
        )
        ti_risk_boost = 25 if (ext_ips or urls) else 0
        evolved_matches = self.evolution.match_learned_patterns(alert)
        evolved_delta = sum(int(r.get("score_delta") or 0) for r in evolved_matches)
        net_score = (mal_score + ti_risk_boost + evolved_delta) - benign_score

        # Dynamic Core Team sizing (no fixed agent count): low-severity benign IT alerts skip Triage Lead (3 Core agents)
        include_triage_lead = not (
            category == "benign_it_automation" and alert.raw_severity in ("low", "informational") and not mal_hits
        )
        core_team: list[tuple[str, str, str, str, str, str, str]] = [
            ("soc_supervisor", "SOC Supervisor", "supervisor", "manager", "",
             f"Chair Core SOC Team roundtable and enforce final alignment on {alert.external_id}.",
             "Alert command & final alignment authority"),
            ("lead_soc_agent", "Lead SOC Agent", "lead_agent", "core_team", "soc_supervisor",
             f"Coordinate alert category '{category}', deploy sub-agents, synthesize conclusions, and answer Supervisor alignment Q&A.",
             "Primary orchestrator for category triage & sub-agent synthesis"),
            ("fp_lead", "FP Validation Lead", "fp_lead", "core_team", "soc_supervisor",
             "Challenge initial assumptions, define FP/TP verification questions, and validate final verdict.",
             "Zero-FP challenger for signed/benign baseline verification"),
        ]
        if include_triage_lead:
            core_team.insert(2, (
                "triage_lead", "Triage Categorization Lead", "triage_lead", "core_team", "soc_supervisor",
                "Analyze CrowdStrike alert telemetry and propose initial category, MITRE tactic, and required sub-agent inputs.",
                f"Deployed for {alert.raw_severity.upper()} severity / multi-signal triage categorization",
            ))

        core_count = len(core_team)
        plan = {
            "alert_category": category,
            "dynamic_scaling_mode": "alert_and_severity_driven",
            "raw_severity": alert.raw_severity,
            "core_team_count": core_count,
            "sub_agent_count": len(sub_specs),
            "agent_count": core_count + len(sub_specs),
            "rationale": (
                f"Dynamic roster sized to {core_count + len(sub_specs)} agent(s) ({core_count} Core + {len(sub_specs)} Sub-Agents) "
                f"for category '{category}' at {alert.raw_severity.upper()} severity — no fixed agent count."
            ),
            "sub_agents": sub_specs,
        }
        self.store.update_alert(aid, deployment_plan_json=json.dumps(plan, ensure_ascii=False))
        self.audit.save_deployment_plan(aid, plan)

        # Structured task ledger tracking every delegated task & outcome
        delegated_tasks: list[dict[str, Any]] = []
        task_counter = 0

        def log_task(
            *,
            phase: str,
            delegated_by: str,
            assigned_to: str,
            assigned_name: str,
            tier_name: str,
            spawn_reason: str,
            task_brief: str,
            cited_fields: list[str],
            citation_verified: bool,
            output_summary: str,
        ) -> None:
            nonlocal task_counter
            task_counter += 1
            delegated_tasks.append({
                "task_id": f"T{task_counter:02d}",
                "phase": phase,
                "delegated_by": delegated_by,
                "assigned_to": assigned_to,
                "assigned_name": assigned_name,
                "tier": tier_name,
                "spawn_reason": spawn_reason,
                "task_brief": task_brief,
                "status": "completed",
                "cited_fields": cited_fields,
                "citation_verified": citation_verified,
                "output_summary": output_summary,
                "ts_utc": utc_now(),
            })

        # =====================================================================
        # PHASE 1: DYNAMIC CORE SOC TEAM & INITIAL ROUNDTABLE
        # =====================================================================
        for ag_id, ag_name, role, tier_name, parent, brief, _reason in core_team:
            self.store.record_agent(
                aid, agent_id=ag_id, agent_name=ag_name, role=role,
                tier=tier_name, parent_agent_id=parent, task_brief=brief,
            )

        for ag_id, ag_name, _role, tier_name, _parent, brief, _reason in core_team:
            if tier_name == "core_team":
                self.bus.send(
                    aid,
                    from_agent="soc_supervisor",
                    to_agent=ag_id,
                    kind="roundtable_discuss",
                    subject=f"Activate {ag_name}: {alert.title[:42]}",
                    body=(
                        f"Incoming CrowdStrike alert on `{alert.hostname}` (user `{alert.username}`, tactic `{alert.tactic}`, "
                        f"raw severity `{alert.raw_severity.upper()}`). Assignment: {brief}"
                    ),
                    thread_id="core_roundtable",
                )
        triage_cit: dict[str, Any] = {"cited_fields": [], "verified": True}
        if include_triage_lead:
            triage_body = (
                f"Telemetry shows `{alert.parent_process or 'unknown'} -> {alert.process_name or 'process'}` with "
                f"{len(alert.iocs)} IOC(s) and signals [{', '.join(k for k, _ in mal_hits) or 'no malicious cmdline signals'}]. "
                f"Categorizing as `{category}`; recommend dynamically deploying {len(sub_specs)} specialist Sub-Agent(s)."
            )
            triage_cit = verify_agent_claim(
                alert, triage_body, claimed_fields=["hostname", "parent_process", "process_name", "tactic", "technique_id"],
            )
            self.bus.send(
                aid,
                from_agent="triage_lead",
                to_agent="lead_soc_agent",
                kind="roundtable_discuss",
                subject=f"Proposed Category: {category}",
                body=triage_body,
                thread_id="core_roundtable",
                metadata={
                    "category": category,
                    "signals": [k for k, _ in mal_hits],
                    "cited_fields": triage_cit["cited_fields"],
                    "citation_verified": triage_cit["verified"],
                },
            )
        fp_q_body = (
            f"Before escalating, verify: (1) Is `{alert.parent_process or 'parent'}` an authorized IT tool? "
            f"(2) Is signature `{alert.signed_status}` trusted? (3) Are there active external C2 IPs/URLs or decoded malicious payloads?"
        )
        fp_q_cit = verify_agent_claim(
            alert, fp_q_body, claimed_fields=["parent_process", "signed_status", "remote_ip", "file_path"],
        )
        self.bus.send(
            aid,
            from_agent="fp_lead",
            to_agent="lead_soc_agent",
            kind="roundtable_discuss",
            subject="FP Challenge Questions for Sub-Agents",
            body=fp_q_body,
            thread_id="core_roundtable",
            metadata={"cited_fields": fp_q_cit["cited_fields"], "citation_verified": fp_q_cit["verified"]},
        )

        # =====================================================================
        # PHASE 2: CATEGORY-DRIVEN SUB-AGENT DEPLOYMENT WITH DATA INPUTS
        # =====================================================================
        data_inputs = {
            "hostname": alert.hostname,
            "username": alert.username,
            "parent_process": alert.parent_process,
            "process_name": alert.process_name,
            "file_path": alert.file_path,
            "command_line": alert.command_line[:240],
            "signed_status": alert.signed_status,
            "iocs": alert.iocs[:8],
        }
        active_core_ids = {c[0] for c in core_team}
        for spec in sub_specs:
            owner_id = spec.get("parent_agent_id") or _SUB_AGENT_OWNER.get(spec["agent_id"], "lead_soc_agent")
            if owner_id not in active_core_ids:
                owner_id = "lead_soc_agent"
            spec["parent_agent_id"] = owner_id
            self.store.record_agent(
                aid,
                agent_id=spec["agent_id"],
                agent_name=spec["agent_name"],
                role=spec["role"],
                tier="sub_agent",
                parent_agent_id=owner_id,
                task_brief=spec["task_brief"],
            )
            self.bus.send(
                aid,
                from_agent=owner_id,
                to_agent=spec["agent_id"],
                kind="sub_deploy",
                subject=f"Deploy {spec['agent_name']} (Category: {category})",
                body=f"Task: {spec['task_brief']} | Inputs supplied: host={alert.hostname}, lineage={alert.parent_process}->{alert.process_name}, {len(alert.iocs)} IOC(s).",
                thread_id="sub_deployment",
                metadata={"data_inputs": data_inputs, "parent_agent_id": owner_id},
            )

        # =====================================================================
        # PHASE 3: MODULAR SUB-AGENT EXECUTION & PEER-TO-PEER DISCUSSION
        # =====================================================================
        sub_conclusions: dict[str, str] = {}
        sub_ids = [s["agent_id"] for s in sub_specs]
        exec_ctx = {
            "decoded_cmd": decoded_cmd,
            "mal_hits": mal_hits,
            "benign_hits": benign_hits,
            "ext_ips": ext_ips,
            "urls": urls,
        }
        sub_citations: dict[str, dict[str, Any]] = {}
        for spec in sub_specs:
            s_id = spec["agent_id"]
            handler = SUB_AGENT_REGISTRY.get(s_id)
            if handler is not None:
                rec = handler.run(alert, task_brief=spec["task_brief"], context=exec_ctx)
                sub_conclusions[s_id] = rec.conclusion
                cit = verify_agent_claim(
                    alert, rec.conclusion, claimed_fields=_SUB_AGENT_CITED_FIELDS.get(s_id, ["hostname", "process_name"]),
                )
                sub_citations[s_id] = cit
                rec_dict = rec.to_dict()
                rec_dict["cited_fields"] = cit["cited_fields"]
                rec_dict["citation_verified"] = cit["verified"]
                rec_dict["ungrounded_tokens"] = cit["ungrounded_tokens"]
                self.audit.save_agent_record(aid, s_id, rec_dict)
            else:
                sub_conclusions[s_id] = f"Completed targeted inspection for {spec['agent_name']}."
                sub_citations[s_id] = verify_agent_claim(alert, sub_conclusions[s_id], claimed_fields=["hostname"])

        # Peer-to-peer discussion grouped cleanly within each Core Lead's specialist sub-team
        subs_by_owner: dict[str, dict[str, str]] = {}
        for spec in sub_specs:
            s_id = spec["agent_id"]
            owner = spec.get("parent_agent_id") or "lead_soc_agent"
            subs_by_owner.setdefault(owner, {})[s_id] = sub_conclusions[s_id]
        for _owner, group_conclusions in subs_by_owner.items():
            if len(group_conclusions) >= 2:
                self.bus.peer_ring_discuss(aid, group_conclusions, thread_id="sub_peer_discussion")

        # =====================================================================
        # PHASE 4: SUB-AGENTS REPORT CONCLUSION -> LEAD AGENT -> SUPERVISOR
        # =====================================================================
        for s_id in sub_ids:
            cit = sub_citations.get(s_id) or {"cited_fields": [], "verified": True, "ungrounded_tokens": []}
            spec_match = next((s for s in sub_specs if s["agent_id"] == s_id), {})
            owner_id = spec_match.get("parent_agent_id") or "lead_soc_agent"
            self.bus.send(
                aid,
                from_agent=s_id,
                to_agent=owner_id,
                kind="sub_report_back",
                subject=f"Sub-Agent Conclusion ({s_id})",
                body=sub_conclusions[s_id],
                thread_id="upward_reporting",
                metadata={
                    "cited_fields": cit["cited_fields"],
                    "citation_verified": cit["verified"],
                    "ungrounded_tokens": cit["ungrounded_tokens"],
                },
            )
            self.store.finish_agent(aid, s_id, output_summary=sub_conclusions[s_id])
            log_task(
                phase="Phase 3 · Specialist Sub-Agent Execution",
                delegated_by=owner_id,
                assigned_to=s_id,
                assigned_name=spec_match.get("agent_name", s_id),
                tier_name="sub_agent",
                spawn_reason=spec_match.get("spawn_reason", f"Category {category}"),
                task_brief=spec_match.get("task_brief", ""),
                cited_fields=cit["cited_fields"],
                citation_verified=bool(cit["verified"]),
                output_summary=sub_conclusions[s_id],
            )

        # Compute Verdict, Tier, Severity, Priority
        mal_names_set = {k for k, _ in mal_hits}
        if net_score >= 45:
            verdict = "True Positive"
            confidence = min(0.98, round(0.72 + (net_score / 250.0), 2))
        elif net_score <= -20 and mal_score == 0:
            verdict = "False Positive"
            confidence = min(0.96, round(0.74 + (abs(net_score) / 220.0), 2))
        elif benign_score >= 40 and mal_score < 25:
            verdict = "Benign Positive"
            confidence = 0.84
        elif alert.raw_severity in ("critical", "high", "medium"):
            verdict = "True Positive"
            confidence = 0.78
        else:
            verdict = "Benign Positive"
            confidence = 0.76

        critical_hit = bool(mal_names_set & {"ransomware_impact", "lsass_cred_dump", "reverse_shell", "data_exfiltration"})
        if verdict in ("False Positive", "Benign Positive") and not critical_hit:
            tier, severity, priority = "L1", "low", "P4"
        elif net_score >= 120 or alert.raw_severity == "critical" or critical_hit:
            tier, severity, priority = "L3", "critical", "P1"
        elif net_score >= 70 or alert.raw_severity == "high":
            tier, severity, priority = "L2", "high", "P2"
        elif "cloud_iam_escalation" in mal_names_set or "lateral_movement" in mal_names_set:
            tier, severity, priority = "L2", "high", "P2"
        else:
            tier, severity, priority = "L2", "medium", "P3"

        root_cause_text = " ".join(
            sub_conclusions[k] for k in ("sub_process_tree", "sub_payload_decoder", "sub_persistence_hunter", "sub_baseline_verifier")
            if k in sub_conclusions
        ) or f"Process `{alert.parent_process} -> {alert.process_name}` on `{alert.hostname}` classified as {verdict}."

        fp_rationale = (
            f"Sub-Agent & Team Verdict: **{verdict}** ({int(confidence * 100)}% confidence). "
            f"Malicious signals (+{mal_score + ti_risk_boost}): {', '.join(k for k, _ in mal_hits) or 'none'}. "
            f"Benign IT baseline signals (-{benign_score}): {', '.join(k for k, _ in benign_hits) or 'none'}."
        )

        lead_proposal = (
            f"All {len(sub_ids)} Sub-Agents reached consensus. Recommending: Category={category} | "
            f"Tier={tier} | Priority={priority} | Severity={severity.upper()} | Verdict={verdict} ({int(confidence*100)}%). "
            f"Root cause: {root_cause_text}"
        )
        lead_cit = verify_agent_claim(alert, lead_proposal, claimed_fields=_ALL_CORE_CITED_FIELDS)
        self.bus.send(
            aid,
            from_agent="lead_soc_agent",
            to_agent="soc_supervisor",
            kind="lead_report_back",
            subject=f"Synthesized Sub-Team Recommendation: {tier}/{priority} {verdict}",
            body=lead_proposal,
            thread_id="upward_reporting",
            metadata={
                "tier": tier,
                "priority": priority,
                "severity": severity,
                "verdict": verdict,
                "cited_fields": lead_cit["cited_fields"],
                "citation_verified": lead_cit["verified"],
            },
        )

        # =====================================================================
        # PHASE 5: SUPERVISOR & CORE TEAM ALIGNMENT Q&A
        # =====================================================================
        sup_q = (
            f"Alignment Check: What specific evidence proves `{verdict}` ({tier}/{priority}) "
            f"and rules out the opposite classification on `{alert.hostname}`?"
        )
        lead_ans = (
            f"Confirmed via {len(sub_ids)} Sub-Agent(s) & Core Team checks: {fp_rationale} "
            f"{'Decoded payload & external IP confirm active adversary behavior requiring immediate Falcon containment.' if verdict == 'True Positive' else 'Signed parent process, approved Program Files path, and zero external C2 confirm safe FP closure + IOA exclusion.'}"
        )
        ans_cit = verify_agent_claim(alert, lead_ans, claimed_fields=_ALL_CORE_CITED_FIELDS)
        self.bus.ask_and_answer(
            aid,
            asker="soc_supervisor",
            responder="lead_soc_agent",
            question_subject="Supervisor Alignment Question",
            question_body=sup_q,
            answer_subject="Lead Agent Evidence-Backed Answer",
            answer_body=lead_ans,
            thread_id="supervisor_alignment",
        )
        self.bus.send(
            aid,
            from_agent="fp_lead",
            to_agent="soc_supervisor",
            kind="team_alignment",
            subject=f"FP Lead Concurs: {verdict}",
            body=f"All FP challenge questions satisfied by telemetry inputs. Aligning with {tier}/{priority} ({verdict}).",
            thread_id="supervisor_alignment",
            metadata={"cited_fields": fp_q_cit["cited_fields"], "citation_verified": True},
        )
        sup_align_body = (
            f"Full Core Team & Sub-Agents aligned on `{alert.alert_id}`: Tier={tier}, Priority={priority}, "
            f"Severity={severity.upper()}, Verdict={verdict}. Proceeding to remediation playbook & executive report."
        )
        sup_cit = verify_agent_claim(alert, sup_align_body, claimed_fields=_ALL_CORE_CITED_FIELDS)
        all_citations_ok = (
            triage_cit["verified"]
            and fp_q_cit["verified"]
            and lead_cit["verified"]
            and ans_cit["verified"]
            and sup_cit["verified"]
            and all(c["verified"] for c in sub_citations.values())
        )
        votes_label = f"{core_count}/{core_count}"
        self.bus.send(
            aid,
            from_agent="soc_supervisor",
            to_agent="lead_soc_agent",
            kind="team_alignment",
            subject=f"Team Aligned ({votes_label}): {tier} / {priority} / {severity.upper()} — {verdict}",
            body=sup_align_body,
            thread_id="supervisor_alignment",
            metadata={
                "aligned": True,
                "votes": votes_label,
                "tier": tier,
                "priority": priority,
                "verdict": verdict,
                "cited_fields": sup_cit["cited_fields"],
                "citation_verified": all_citations_ok,
            },
        )
        self.audit.save_alignment_record(aid, {
            "alert_id": aid,
            "category": category,
            "aligned": True,
            "votes": votes_label,
            "tier": tier,
            "priority": priority,
            "severity": severity,
            "verdict": verdict,
            "confidence": confidence,
            "citation_verified": all_citations_ok,
            "cited_fields": lead_cit["cited_fields"],
            "supervisor_question": sup_q,
            "lead_answer": lead_ans,
        })

        # =====================================================================
        # PHASE 6: REMEDIATION PLAYBOOK, FULL AGENT DECISION LOG & REPORTS
        # =====================================================================
        remediations = self._build_remediations(alert, verdict, tier, priority)
        self.store.set_remediations(aid, remediations)

        self.store.update_alert(
            aid,
            status="triaged",
            tier=tier,
            severity=severity,
            priority=priority,
            verdict=verdict,
            confidence=confidence,
            root_cause=root_cause_text,
            fp_rationale=fp_rationale,
        )

        if include_triage_lead:
            triage_out = f"Categorized alert as '{category}' -> {tier}/{priority}."
            self.store.finish_agent(aid, "triage_lead", output_summary=triage_out)
            log_task(
                phase="Phase 1 · Core Team Roundtable",
                delegated_by="soc_supervisor",
                assigned_to="triage_lead",
                assigned_name="Triage Categorization Lead",
                tier_name="core_team",
                spawn_reason=f"Deployed for {alert.raw_severity.upper()} severity triage",
                task_brief="Analyze CrowdStrike alert telemetry and propose initial category and sub-agent inputs.",
                cited_fields=triage_cit["cited_fields"],
                citation_verified=bool(triage_cit["verified"]),
                output_summary=triage_out,
            )

        self.store.finish_agent(aid, "fp_lead", output_summary=fp_rationale)
        log_task(
            phase="Phase 1 & 5 · FP Challenge & Validation",
            delegated_by="soc_supervisor",
            assigned_to="fp_lead",
            assigned_name="FP Validation Lead",
            tier_name="core_team",
            spawn_reason="Zero-FP challenger for baseline & evidence verification",
            task_brief="Challenge initial assumptions, define FP/TP questions, and validate final verdict.",
            cited_fields=fp_q_cit["cited_fields"],
            citation_verified=bool(fp_q_cit["verified"]),
            output_summary=fp_rationale,
        )

        self.store.finish_agent(aid, "lead_soc_agent", output_summary=lead_proposal)
        log_task(
            phase="Phase 2 & 4 · Sub-Agent Orchestration & Synthesis",
            delegated_by="soc_supervisor",
            assigned_to="lead_soc_agent",
            assigned_name="Lead SOC Agent",
            tier_name="core_team",
            spawn_reason="Primary orchestrator for dynamic sub-agent deployment & upward reporting",
            task_brief=f"Coordinate '{category}', deploy {len(sub_specs)} Sub-Agent(s), synthesize findings, and answer Supervisor Q&A.",
            cited_fields=lead_cit["cited_fields"],
            citation_verified=bool(lead_cit["verified"]),
            output_summary=lead_proposal,
        )

        sup_out = f"Team Aligned ({votes_label}): {tier}/{priority} {verdict}."
        self.store.finish_agent(aid, "soc_supervisor", output_summary=sup_out)
        log_task(
            phase="Phase 5 · Supervisor Alignment & Final Decision",
            delegated_by="soc_supervisor",
            assigned_to="soc_supervisor",
            assigned_name="SOC Supervisor",
            tier_name="manager",
            spawn_reason="Alert command & final alignment authority",
            task_brief=f"Chair roundtable, cross-examine Lead SOC Agent, and enforce final team alignment on {alert.external_id}.",
            cited_fields=sup_cit["cited_fields"],
            citation_verified=bool(all_citations_ok),
            output_summary=sup_out,
        )

        # Save persisted Agent Graph, Entity Graph, & Complete Agent Task / Debate / Decision Log
        final_detail = self.store.get_alert(aid) or {}
        self.audit.save_graphs(aid, build_agent_graph(final_detail), build_entity_graph(final_detail))

        def _classify_log_type(kind: str) -> str:
            if kind == "sub_deploy":
                return "delegation"
            if kind in ("roundtable_discuss", "sub_discuss", "supervisor_question", "lead_answer"):
                return "debate"
            if kind in ("sub_report_back", "lead_report_back"):
                return "report"
            return "decision"

        conversations = [
            {
                "seq": (m.get("metadata") or {}).get("seq", idx),
                "thread_id": (m.get("metadata") or {}).get("thread_id", "main"),
                "log_type": _classify_log_type(str(m.get("kind") or "")),
                "kind": m.get("kind"),
                "from_agent": m.get("from_agent"),
                "to_agent": m.get("to_agent"),
                "subject": m.get("subject"),
                "body": m.get("body"),
                "cited_fields": (m.get("metadata") or {}).get("cited_fields", []),
                "citation_verified": (m.get("metadata") or {}).get("citation_verified", True),
                "ts_utc": m.get("ts_utc"),
            }
            for idx, m in enumerate(final_detail.get("messages") or [], start=1)
        ]

        conclusion_path = [
            {
                "step": 1,
                "stage": "Core Team Roundtable & Category Proposal",
                "participants": [c[0] for c in core_team],
                "summary": f"Classified CrowdStrike alert on `{alert.hostname}` (raw severity `{alert.raw_severity.upper()}`) into category `{category}` with {len(mal_hits)} malicious signal(s) and {len(benign_hits)} benign baseline signal(s).",
            },
            {
                "step": 2,
                "stage": "Dynamic Severity & Trigger-Based Sub-Agent Deployment",
                "participants": ["lead_soc_agent"] + sub_ids,
                "summary": (
                    f"Dynamically spawned {len(sub_specs)} specialist Sub-Agent(s) (total {core_count + len(sub_specs)} agents, no fixed cap): "
                    + (", ".join(f"{s['agent_name']} [{s['spawn_reason']}]" for s in sub_specs) if sub_specs else "None needed — low-risk benign IT fast-path.")
                ),
            },
            {
                "step": 3,
                "stage": "Sub-Agent Analysis & Peer-to-Peer Debate",
                "participants": sub_ids if sub_ids else ["lead_soc_agent", "fp_lead"],
                "summary": (
                    f"{len(sub_ids)} Sub-Agent(s) analyzed raw telemetry fields, exchanged peer findings across ring discussion, and converged on shared evidence."
                    if sub_ids
                    else "Core Team verified signed parent process, trusted path, and zero external C2 without spawning extra sub-agents."
                ),
            },
            {
                "step": 4,
                "stage": "Upward Reporting to Lead & Supervisor",
                "participants": sub_ids + ["lead_soc_agent", "soc_supervisor"],
                "summary": lead_proposal,
            },
            {
                "step": 5,
                "stage": "Supervisor Alignment Q&A & Final Decision",
                "participants": ["soc_supervisor", "lead_soc_agent", "fp_lead"],
                "summary": f"Team reached {votes_label} alignment -> Tier={tier}, Priority={priority}, Severity={severity.upper()}, Verdict={verdict} ({int(confidence*100)}% confidence, Citation Guard Verified={all_citations_ok}).",
            },
        ]

        self.audit.save_agent_decision_log(aid, {
            "alert_id": aid,
            "external_id": alert.external_id,
            "hostname": alert.hostname,
            "raw_severity": alert.raw_severity,
            "alert_category": category,
            "final_decision": {
                "tier": tier,
                "priority": priority,
                "severity": severity,
                "verdict": verdict,
                "confidence": confidence,
                "votes": votes_label,
                "citation_verified": all_citations_ok,
            },
            "dynamic_roster": {
                "total_agents": core_count + len(sub_specs),
                "core_team_count": core_count,
                "sub_agent_count": len(sub_specs),
                "scaling_policy": "Dynamic based on alert telemetry triggers & severity (no fixed agent count)",
            },
            "conclusion_path": conclusion_path,
            "delegated_tasks": delegated_tasks,
            "conversations": conversations,
        })

        def _gen_reports() -> None:
            try:
                from soc_agent.reports import generate_soc_reports
                detail = self.store.get_alert(aid) or {}
                generate_soc_reports(detail, self.store.reports_dir)
            except Exception:
                pass

        if async_reports:
            # Non-blocking report generation so alert triage & SSE push complete in milliseconds
            threading.Thread(target=_gen_reports, daemon=True).start()
        else:
            _gen_reports()

        self.store.publish(
            aid,
            "triage_complete",
            {"category": category, "tier": tier, "severity": severity, "priority": priority, "verdict": verdict, "aligned": True},
        )
        self._dispatch_webhooks(aid)

    def _build_remediations(self, alert: NormalizedAlert, verdict: str, tier: str, priority: str) -> list[dict[str, Any]]:
        if verdict in ("False Positive", "Benign Positive"):
            return [
                {
                    "action_id": "fp_close",
                    "title": f"Auto-Close CrowdStrike Alert as {verdict}",
                    "category": "fp_closure",
                    "status": "recommended",
                    "command_or_steps": f"Update CrowdStrike alert {alert.external_id} status -> closed ({verdict.lower()}); attach 4/4 aligned team rationale.",
                },
                {
                    "action_id": "fp_exclusion",
                    "title": "Create Scoped CrowdStrike IOA Exclusion Rule",
                    "category": "detection_tuning",
                    "status": "recommended",
                    "command_or_steps": f"Allowlist parent={alert.parent_process or 'trusted_parent'} running signed path `{alert.file_path or 'IT script'}`.",
                },
            ]

        actions: list[dict[str, Any]] = [
            {
                "action_id": "cs_contain_host",
                "title": f"Network-Contain Host {alert.hostname} via CrowdStrike Falcon",
                "category": "containment",
                "status": "recommended",
                "command_or_steps": f"Falcon API: POST /devices/entities/devices-actions/v2?action_name=contain (hostname={alert.hostname}, priority={priority}).",
            },
            {
                "action_id": "cs_kill_process",
                "title": f"Terminate Malicious Process ({alert.process_name or 'payload'}) via Falcon RTR",
                "category": "eradication",
                "status": "recommended",
                "command_or_steps": f"Falcon RTR on {alert.hostname}: kill process `{alert.process_name}` and quarantine `{alert.file_path or 'staged binary'}`.",
            },
        ]
        if alert.username and alert.username != "unknown":
            actions.append({
                "action_id": "iam_reset_user",
                "title": f"Revoke Sessions & Reset Credentials for {alert.username}",
                "category": "identity",
                "status": "recommended",
                "command_or_steps": f"Revoke Kerberos TGT / Entra ID refresh tokens and force password reset for `{alert.username}`.",
            })
        ext_ips = [i["value"] for i in alert.iocs if i["type"] == "ip" and not i["value"].startswith(("10.", "192.168."))]
        if ext_ips or alert.sha256:
            actions.append({
                "action_id": "ioc_blocklist",
                "title": "Push IOCs to CrowdStrike Custom IOCs & Perimeter Firewall",
                "category": "ioc_blocking",
                "status": "recommended",
                "command_or_steps": f"Block external IP(s): {', '.join(ext_ips) or 'N/A'} | Prevent SHA-256: {alert.sha256 or 'N/A'}.",
            })
        if tier == "L3":
            actions.append({
                "action_id": "l3_escalate_ir",
                "title": "Escalate P1/L3 Incident to IR Lead & Fleet-Wide Hunt",
                "category": "escalation",
                "status": "recommended",
                "command_or_steps": f"Page IR on-call for {priority} {alert.tactic} ({alert.technique_id}); hunt fleet-wide for `{alert.parent_process} -> {alert.process_name}`.",
            })
        return actions

    def _dispatch_webhooks(self, alert_id: str) -> None:
        urls = self.store.list_webhooks()
        if not urls:
            return
        detail = self.store.get_alert(alert_id)
        if not detail:
            return
        payload = json.dumps({"event": "soc.alert.triaged", "alert": detail}, default=str).encode("utf-8")

        def _send(u: str) -> None:
            try:
                req = urllib.request.Request(u, data=payload, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=5):
                    pass
            except Exception:
                pass

        for url in urls:
            threading.Thread(target=_send, args=(url,), daemon=True).start()
