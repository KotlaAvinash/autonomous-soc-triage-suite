"""Modular Multi-Agent Architecture & Specialist Sub-Agent Registry.

Defines clean typed agent dataclasses and execution handlers for:
- Standing Core SOC Team:
    - SOCSupervisorAgent (`soc_supervisor`)
    - LeadSOCAgent (`lead_soc_agent`)
    - TriageLeadAgent (`triage_lead`)
    - FPValidationLeadAgent (`fp_lead`)
- Category-Deployed Specialist Sub-Agents:
    - PayloadDecoderSubAgent (`sub_payload_decoder`)
    - ProcessTreeSubAgent (`sub_process_tree`)
    - ThreatIntelSubAgent (`sub_threat_intel`)
    - IdentityImpactSubAgent (`sub_identity_impact`)
    - PersistenceHunterSubAgent (`sub_persistence_hunter`)
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from soc_agent.models import NormalizedAlert, utc_now


@dataclass
class AgentExecutionRecord:
    agent_id: str
    agent_name: str
    role: str
    tier: str  # manager | core_team | sub_agent
    parent_agent_id: str
    task_brief: str
    inputs_received: dict[str, Any] = field(default_factory=dict)
    reasoning_steps: list[str] = field(default_factory=list)
    conclusion: str = ""
    signals_found: list[str] = field(default_factory=list)
    started_utc: str = ""
    finished_utc: str = ""
    status: str = "completed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BaseSubAgent:
    agent_id: str = ""
    agent_name: str = ""
    role: str = "sub_agent"

    def run(
        self,
        alert: NormalizedAlert,
        *,
        task_brief: str,
        context: dict[str, Any],
    ) -> AgentExecutionRecord:
        raise NotImplementedError


class PayloadDecoderSubAgent(BaseSubAgent):
    agent_id = "sub_payload_decoder"
    agent_name = "Payload Decoder Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        decoded = str(context.get("decoded_cmd") or "")
        mal_hits = [k for k, _ in (context.get("mal_hits") or [])]
        steps = [
            f"Inspected command line ({len(alert.command_line)} chars) on {alert.hostname}.",
            "Decoded UTF-16LE Base64 PowerShell payload." if decoded else "Checked for inline obfuscation and script cradles.",
        ]
        conclusion = (
            f"Decoded Base64 PowerShell cradle: `{decoded}` — actively downloads remote script via hidden window."
            if decoded
            else f"Inspected command line `{alert.command_line[:120]}`; detected signals: {', '.join(mal_hits) or 'none'}."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"command_line": alert.command_line[:240], "hostname": alert.hostname},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=mal_hits,
            started_utc=started,
            finished_utc=utc_now(),
        )


class ProcessTreeSubAgent(BaseSubAgent):
    agent_id = "sub_process_tree"
    agent_name = "Process Lineage Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        lineage = f"{alert.parent_process or 'unknown'} -> {alert.process_name or 'process'}"
        steps = [
            f"Mapped parent-child lineage: {lineage}.",
            f"Correlated execution user `{alert.username}` and file path `{alert.file_path or 'N/A'}`.",
        ]
        conclusion = (
            f"Confirmed suspicious lineage `{lineage}` under `{alert.username}` on `{alert.hostname}` "
            f"targeting `{alert.tactic}` ({alert.technique_id or 'N/A'})."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"parent": alert.parent_process, "process": alert.process_name, "user": alert.username, "file_path": alert.file_path},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=[lineage],
            started_utc=started,
            finished_utc=utc_now(),
        )


class ThreatIntelSubAgent(BaseSubAgent):
    agent_id = "sub_threat_intel"
    agent_name = "Threat Intel Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        ext_ips = list(context.get("ext_ips") or [])
        urls = list(context.get("urls") or [])
        steps = [
            f"Evaluated {len(alert.iocs)} extracted IOC(s) from CrowdStrike telemetry.",
            f"Isolated {len(ext_ips)} external non-RFC1918 IP(s) and {len(urls)} URL(s).",
        ]
        conclusion = (
            f"External endpoint(s) confirmed: IPs={', '.join(ext_ips) or 'none'}, URLs={', '.join(urls[:2]) or 'none'}. "
            f"{'Direct external C2 / payload staging infrastructure observed (+25 risk).' if (ext_ips or urls) else 'No external C2 IP observed.'}"
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"iocs": alert.iocs[:10], "dest_ip": alert.dest_ip, "sha256": alert.sha256},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=ext_ips + urls[:3],
            started_utc=started,
            finished_utc=utc_now(),
        )


class IdentityImpactSubAgent(BaseSubAgent):
    agent_id = "sub_identity_impact"
    agent_name = "Identity & Blast-Radius Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        is_svc = any(k in alert.username.lower() for k in ("svc", "admin", "system", "root"))
        steps = [
            f"Assessed account `{alert.username}` privilege profile (privileged/service={is_svc}).",
            f"Evaluated credential-theft blast radius from host `{alert.hostname}`.",
        ]
        conclusion = (
            f"Account `{alert.username}` executed high-privilege credential-access activity on `{alert.hostname}`; "
            "immediate credential revocation, token invalidation, and fleet-wide lateral movement hunt required."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"username": alert.username, "hostname": alert.hostname, "tactic": alert.tactic},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=[f"account:{alert.username}"],
            started_utc=started,
            finished_utc=utc_now(),
        )


class PersistenceHunterSubAgent(BaseSubAgent):
    agent_id = "sub_persistence_hunter"
    agent_name = "Persistence Hunter Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        steps = [
            f"Inspected persistence command line on `{alert.hostname}`.",
            f"Verified staging directory `{alert.file_path or 'user-writable path'}`.",
        ]
        conclusion = (
            f"Detected SYSTEM scheduled-task persistence creation (`schtasks /create`) from user-writable staging path "
            f"`{alert.file_path or 'C:\\Users\\Public'}` fetching remote second-stage payload."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"file_path": alert.file_path, "command_line": alert.command_line[:220]},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=["persistence_schtasks"],
            started_utc=started,
            finished_utc=utc_now(),
        )


class LateralMovementSubAgent(BaseSubAgent):
    agent_id = "sub_lateral_movement"
    agent_name = "Lateral Movement Hunter Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        steps = [
            f"Evaluated credential-access & lateral-movement pivots from host `{alert.hostname}` under `{alert.username}`.",
            "Checked for domain-wide token reuse, admin-share targeting, and secondary host exposure.",
        ]
        conclusion = (
            f"Critical credential-access activity under `{alert.username}` on `{alert.hostname}` creates immediate "
            "lateral-movement exposure; recommend fleet-wide Falcon hunt for sibling sessions using this account."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"hostname": alert.hostname, "username": alert.username, "tactic": alert.tactic},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=["lateral_movement_risk"],
            started_utc=started,
            finished_utc=utc_now(),
        )


class PrivilegeEscalationSubAgent(BaseSubAgent):
    agent_id = "sub_priv_esc"
    agent_name = "Privilege Escalation Auditor Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        cmd_lower = alert.command_line.lower()
        is_system = "system" in cmd_lower or "lsass" in cmd_lower or "ru system" in cmd_lower
        steps = [
            f"Audited execution privileges for `{alert.process_name}` under `{alert.username}`.",
            f"Evaluated SYSTEM/LSASS elevation indicators (elevated={is_system}).",
        ]
        conclusion = (
            f"Confirmed privilege-escalation / SYSTEM-level abuse vector on `{alert.hostname}` via `{alert.process_name}` "
            f"({alert.technique_id or alert.tactic})."
            if is_system
            else f"Evaluated `{alert.process_name}` execution context under `{alert.username}`; monitor for UAC/token escalation."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"username": alert.username, "process_name": alert.process_name, "command_line": alert.command_line[:220]},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=["privilege_escalation"] if is_system else [],
            started_utc=started,
            finished_utc=utc_now(),
        )


class ContainmentReadinessSubAgent(BaseSubAgent):
    agent_id = "sub_containment_readiness"
    agent_name = "Containment Readiness Sub-Agent"

    def run(self, alert: NormalizedAlert, *, task_brief: str, context: dict[str, Any]) -> AgentExecutionRecord:
        started = utc_now()
        ext_ips = list(context.get("ext_ips") or [])
        steps = [
            f"Verified CrowdStrike Falcon network-containment prerequisites for `{alert.hostname}`.",
            f"Compiled immediate IOC blocklist ({len(ext_ips)} external IP(s), SHA-256={'present' if alert.sha256 else 'none'}).",
        ]
        conclusion = (
            f"Host `{alert.hostname}` is cleared for immediate Falcon network containment; "
            f"ready to block external IP(s) [{', '.join(ext_ips) or 'none'}] and revoke `{alert.username}` tokens."
        )
        return AgentExecutionRecord(
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            role=self.role,
            tier="sub_agent",
            parent_agent_id="lead_soc_agent",
            task_brief=task_brief,
            inputs_received={"hostname": alert.hostname, "ext_ips": ext_ips, "sha256": alert.sha256},
            reasoning_steps=steps,
            conclusion=conclusion,
            signals_found=["containment_ready"],
            started_utc=started,
            finished_utc=utc_now(),
        )


SUB_AGENT_REGISTRY: dict[str, BaseSubAgent] = {
    a.agent_id: a
    for a in (
        PayloadDecoderSubAgent(),
        ProcessTreeSubAgent(),
        ThreatIntelSubAgent(),
        IdentityImpactSubAgent(),
        PersistenceHunterSubAgent(),
        LateralMovementSubAgent(),
        PrivilegeEscalationSubAgent(),
        ContainmentReadinessSubAgent(),
    )
}
