"""Deterministic severity, priority (P1-P4), and L1/L2/L3 escalation policy."""

from __future__ import annotations

from dataclasses import dataclass
import re

CRITICAL_KEYWORDS = re.compile(
    r"\b(ransomware|exfiltration|domain\s*admin|mimikatz|lsass|cobalt\s*strike|"
    r"golden\s*ticket|silver\s*ticket|dcsync|kerberoast|webshell|backdoor|"
    r"apt\d+|lockbit|blackcat|ryuk|conti|wipe|bootkit|rootkit|c2|beacon)\b",
    re.IGNORECASE,
)

HIGH_KEYWORDS = re.compile(
    r"\b(credential\s*dump|lateral\s*movement|privilege\s*escalation|"
    r"powershell\s*-enc|encodedcommand|scheduled\s*task|persistence|"
    r"brute\s*force|pass[- ]the[- ]hash|rdp|wmiexec|psexec|rundll32|"
    r"regsvr32|certutil|msbuild|cscript|mshta|suspicious\s*injection)\b",
    re.IGNORECASE,
)

SEVERITY_TO_PRIORITY = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "informational": "P4",
}

PRIORITY_TO_SLA = {
    "P1": "< 15 min",
    "P2": "< 30 min",
    "P3": "< 2 hours",
    "P4": "< 24 hours",
}

TIER_TO_AUTOMATION = {
    "L1": "autonomous",
    "L2": "hitl_approval",
    "L3": "immediate_page",
}


@dataclass(frozen=True)
class PolicyDecision:
    severity: str
    priority: str
    escalate_to: str
    automation_mode: str
    sla: str
    guardrail_triggered: str | None = None


def normalize_severity(raw_level: str | None, risk_score: int | float | None = None) -> str:
    """Normalize Sigma/Elastic/YARA/Splunk severity into Critical/High/Medium/Low/Informational."""
    if raw_level:
        lvl = str(raw_level).strip().lower()
        if lvl in ("critical", "crit", "p1", "sev1"):
            return "Critical"
        if lvl in ("high", "p2", "sev2"):
            return "High"
        if lvl in ("medium", "med", "moderate", "p3", "sev3"):
            return "Medium"
        if lvl in ("low", "p4", "sev4"):
            return "Low"
        if lvl in ("informational", "info"):
            return "Informational"

    if risk_score is not None:
        score = float(risk_score)
        if score >= 75:
            return "Critical"
        if score >= 48:
            return "High"
        if score >= 22:
            return "Medium"
        return "Low"

    return "Medium"


def apply_escalation_policy(
    text: str,
    severity: str,
    triage_verdict: str = "True Positive",
    asset_criticality: str = "medium",
    confidence: float = 1.0,
) -> PolicyDecision:
    """Apply deterministic P1-P4 and L1/L2/L3 escalation rules with safety guardrails."""
    sev = severity
    guardrail: str | None = None

    # Guardrail 1: Critical indicators always escalate to Critical / P1 / L3
    if CRITICAL_KEYWORDS.search(text):
        sev = "Critical"
        guardrail = "CRITICAL_INDICATOR_OVERRIDE"
    elif HIGH_KEYWORDS.search(text) and sev in ("Low", "Informational", "Medium"):
        sev = "High"
        guardrail = "HIGH_INDICATOR_UPGRADE"

    # Guardrail 2: Critical asset upgrade for High -> Critical when True Positive
    if (
        asset_criticality.lower() in ("critical", "tier0", "domain_controller", "prod_db")
        and sev == "High"
        and triage_verdict == "True Positive"
    ):
        sev = "Critical"
        guardrail = guardrail or "CRITICAL_ASSET_UPGRADE"

    priority = SEVERITY_TO_PRIORITY.get(sev.lower(), "P3")

    # False/Benign positives without critical indicators stay at L1 unless confidence is low
    if triage_verdict in ("False Positive", "Benign Positive") and sev != "Critical":
        tier = "L1" if confidence >= 0.65 else "L2"
        if tier == "L2":
            guardrail = "LOW_CONFIDENCE_HITL_FALLBACK"
    elif priority == "P1":
        tier = "L3"
    elif priority == "P2":
        tier = "L2"
    elif priority == "P3":
        tier = "L2" if (asset_criticality.lower() in ("high", "critical") or confidence < 0.65) else "L1"
    else:  # P4
        tier = "L1" if confidence >= 0.65 else "L2"

    return PolicyDecision(
        severity=sev,
        priority=priority,
        escalate_to=tier,
        automation_mode=TIER_TO_AUTOMATION[tier],
        sla=PRIORITY_TO_SLA[priority],
        guardrail_triggered=guardrail,
    )
