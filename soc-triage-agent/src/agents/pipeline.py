"""End-to-End Autonomous SOC Triage, Live YARA + pySigma Correlation & Tiered Escalation Pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import joblib

from src.agents.normalizer import normalize_alert
from src.agents.playbook_rag import PlaybookRetriever
from src.agents.sigma_matcher import SigmaMatcher
from src.agents.tier_router import execute_tier_action
from src.agents.yara_scanner import YaraScanner
from src.etl.policy import apply_escalation_policy

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts"


class SOCTriagePipeline:
    def __init__(self, load_yara: bool = True, load_sigma: bool = True) -> None:
        model_path = ARTIFACTS_DIR / "soc_classifier.joblib"
        if not model_path.exists():
            raise FileNotFoundError(f"Trained model not found at {model_path}. Run train_classifier.py first.")
        self.models: dict[str, Any] = joblib.load(model_path)
        self.retriever = PlaybookRetriever()
        self.yara_scanner = YaraScanner() if load_yara else None
        self.sigma_matcher = SigmaMatcher() if load_sigma else None

    def _predict_with_confidence(self, target: str, text: str, default: str) -> tuple[str, float]:
        model = self.models.get(target)
        if model is None:
            return default, 1.0
        pred = str(model.predict([text])[0])
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba([text])[0]
            conf = float(max(probs))
        else:
            conf = 0.85
        return pred, round(conf, 4)

    def triage(self, raw_alert: dict[str, Any]) -> dict[str, Any]:
        norm = normalize_alert(raw_alert)

        # 1a. Live YARA artifact scan (all 755+ Neo23x0 rules with external vars)
        yara_matches = (
            self.yara_scanner.scan_text(
                norm.artifact_text,
                filename=str(raw_alert.get("filename") or ""),
                filepath=str(raw_alert.get("filepath") or ""),
            )
            if self.yara_scanner
            else []
        )

        # 1b. Live pySigma structured log event correlation
        structured_event = raw_alert.get("log_event") if isinstance(raw_alert.get("log_event"), dict) else None
        if structured_event is None:
            structured_event = {
                "CommandLine": raw_alert.get("command_line") or raw_alert.get("description") or "",
                "Image": raw_alert.get("image") or raw_alert.get("process_name") or "",
                "ParentImage": raw_alert.get("parent_image") or "",
                "rule_title": raw_alert.get("rule_title") or "",
                "product": raw_alert.get("product") or "",
            }
        sigma_matches = self.sigma_matcher.match_event(structured_event) if self.sigma_matcher else []

        enriched_text = norm.canonical_text
        if yara_matches:
            names = ", ".join(m["rule"] for m in yara_matches[:6])
            enriched_text += f" [YARA_MATCH] {names}."
        if sigma_matches:
            s_names = ", ".join(m["title"] for m in sigma_matches[:4])
            enriched_text += f" [SIGMA_MATCH] {s_names}."

        # 2. Multi-task calibrated ensemble predictions (trained directly on playbooks, SOAR, rules & SOC datasets)
        alert_type, type_conf = self._predict_with_confidence("alert_type", enriched_text, "Suspicious Activity")
        ml_severity, sev_conf = self._predict_with_confidence("severity", enriched_text, "Medium")
        verdict, verdict_conf = self._predict_with_confidence("triage_verdict", enriched_text, "True Positive")
        decision_action, action_conf = self._predict_with_confidence("decision_action", enriched_text, "isolate_host_and_terminate")

        # Upgrade severity if YARA matched a high-score rule
        for ym in yara_matches:
            score = ym.get("meta", {}).get("score")
            if isinstance(score, int) and score >= 75:
                ml_severity = "Critical"
                verdict = "True Positive"
            elif isinstance(score, int) and score >= 60 and ml_severity in ("Low", "Medium"):
                ml_severity = "High"
                verdict = "True Positive"

        # Upgrade severity if pySigma matched a critical/high rule
        for sm in sigma_matches:
            lvl = str(sm.get("level") or "").lower()
            if lvl == "critical":
                ml_severity = "Critical"
                verdict = "True Positive"
            elif lvl == "high" and ml_severity in ("Low", "Medium"):
                ml_severity = "High"
                verdict = "True Positive"

        # Respect explicit informational/low blocked-scan signals on low-criticality assets when no YARA/Sigma matched
        low_text = enriched_text.lower()
        if (
            norm.asset_criticality == "low"
            and not yara_matches
            and not sigma_matches
            and any(k in low_text for k in ("informational", "port scan blocked", "blocked at firewall"))
            and ml_severity == "High"
        ):
            ml_severity = "Low"

        overall_conf = round(min(type_conf, sev_conf, verdict_conf), 4)

        # 3. Deterministic policy & safety guardrails (P1-P4 / L1-L3)
        policy = apply_escalation_policy(
            text=enriched_text,
            severity=ml_severity,
            triage_verdict=verdict,
            asset_criticality=norm.asset_criticality,
            confidence=overall_conf,
        )

        # 4. Playbook RAG retrieval
        playbooks = self.retriever.retrieve(enriched_text, alert_type=alert_type, top_k=3)

        # 5. Tiered execution / HITL gate
        execution = execute_tier_action(
            tier=policy.escalate_to,
            alert_id=norm.alert_id,
            alert_type=alert_type,
            priority=policy.priority,
            severity=policy.severity,
            sla=policy.sla,
            playbooks=playbooks,
        )

        return {
            "alert_id": norm.alert_id,
            "source": norm.source,
            "mitre_techniques": norm.mitre_techniques,
            "yara_matches": yara_matches,
            "sigma_matches": sigma_matches,
            "classification": {
                "alert_type": alert_type,
                "triage_verdict": verdict,
                "severity": policy.severity,
                "priority": policy.priority,
                "decision_action": decision_action,
                "decision_action_confidence": action_conf,
                "confidence": overall_conf,
                "guardrail_triggered": policy.guardrail_triggered,
            },
            "routing": {
                "escalate_to": policy.escalate_to,
                "automation_mode": policy.automation_mode,
                "sla": policy.sla,
            },
            "matched_playbooks": playbooks,
            "execution": execution,
        }
