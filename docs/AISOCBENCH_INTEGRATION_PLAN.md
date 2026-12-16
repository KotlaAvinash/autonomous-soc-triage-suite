# Integration Plan: Autonomous SOC Triage Suite + `aisocbench-main.zip`

This document defines the exact architecture and file-by-file integration plan to merge **`soc-agent/`**, **`soc-triage-agent/`**, and **`soc-playbooks/`** (3,163 Sigma rules, 755 YARA rules, 2,480+ Elastic rules, 3,077+ Splunk detections, 662 IR playbooks) into **`aisocbench-main.zip`**.

---

## 1. Exact File-by-File Mapping

| Source Component (This Repo / Corpus) | Target File in `aisocbench-main` | Integration Action |
| :--- | :--- | :--- |
| `soc-triage-agent/src/agents/yara_scanner.py`<br>`soc-triage-agent/src/agents/sigma_matcher.py`<br>`soc-triage-agent/artifacts/soc_classifier.joblib` | `backend/app/detection.py` | Augment the 11 hardcoded regex `RULES` with live **YARA** scanning (`yara-python`), **Sigma/Elastic** rule matching, and **Stage-0 ML classification** (`alert_type`, `severity`, `priority`, `escalate_to`, `triage_verdict`). |
| `soc-agent/src/soc_agent/store.py` (`find_recent_duplicate`) | `backend/app/detection.py` & `backend/app/ingest.py` | Extend the `ingested_events` 600s window check to **deduplicate** identical `(tenant_id, entity, matched_rule_id)` alerts, incrementing `occurrence_count` instead of triggering duplicate AI inference. |
| `soc-agent/src/soc_agent/orchestrator.py` (`_MALICIOUS_CMD_SIGNALS`, `P1/L3` guardrails)<br>`soc-triage-agent/src/etl/policy.py` | `ai-agents/registry.py` (`ROLES`) & `backend/app/workflow.py` | Enforce **Stage-0 Gatekeeping** before `ai-agents/analyst.py` (`triage` / `deep` / `advanced`):<br>• **L1 Autonomous** (`P4/P3`, Benign/FP, confidence >= 0.85, no critical hits): handle locally in worker runtime (**0 LLM calls**).<br>• **L2 HITL** (`P2/High` or ambiguous `< 0.85`): route to `deep` + `workflow.py` HITL approval (`HIGH_IMPACT_ACTIONS`).<br>• **L3 Critical** (`P1/Critical`, Ransomware, LSASS/Mimikatz, Exfiltration, C2): force `advanced` + `voice` (`< 15 min` SLA). |
| `soc-triage-agent/src/agents/playbook_rag.py`<br>`soc-triage-agent/artifacts/playbook_index.json` | `backend/app/investigation.py` & `backend/app/workflow.py` (`BLAST_RADIUS`, `ROLLBACK_PLAN`) | Inject top-3 matched `atc-react` (`RA` IDs), `guardsight`, `cert-sg-irm`, and `socfortress` playbook steps into case snapshots and HITL remediation cards. |
| `soc-agent/src/soc_agent/citation_guard.py` | `ai-agents/analyst.py` & `ai-agents/registry.py` (`verification` role) | Expand closed-book citation verification beyond IPv4/SHA-256 to validate **MITRE ATT&CK IDs (`T\d{4}`)**, **YARA/Sigma rule IDs**, and **Playbook IDs** against the supplied snapshot/RAG context. Reject ungrounded claims -> `"inconclusive"` -> L2 HITL. |
| `soc-playbooks/03_detection_rules_severity/` | `backend/app/detection_engineering.py` | Wire Sigma, Elastic, and Splunk Security Content as ground-truth templates for the `detection_engineering` worker. |
| `soc-triage-agent/src/models/train_classifier.py` | `backend/app/cases.py` & `backend/app/workflow.py` | Export every human L2/L3 `approve` / `reject` / `false_positive` decision to `data/hitl_feedback.jsonl` for periodic retraining. |

---

## 2. How This Solves Hallucinations & Traffic

1. **~70–85% LLM/API Traffic Reduction:**
   - **600s Event Deduplication** collapses alert bursts at ingest.
   - **Stage-0 Local ML + YARA + Sigma Gatekeeper** (`<10ms` local CPU) resolves high-confidence `L1` Benign/False Positives autonomously with **0 external LLM calls**.
   - **Local LLM Option:** Fine-tune a small local model (`Qwen-2.5-7B` / `Llama-3.1-8B`) on `05_datasets/soc-triage-opensec-chat/train.jsonl` + `cti-bench` so even `L2`/`L3` reasoning stays on-prem.
2. **Near-Zero Hallucinations:**
   - Deterministic `policy.py` guardrails prevent any model from downgrading `P1/Critical` threats (`Ransomware`, `LSASS`, `Exfiltration`, `C2`) to `L1`.
   - `verification` + `citation_guard.py` deterministically blocks any response citing an IPv4, SHA-256, MITRE technique, rule ID, or playbook ID absent from the raw telemetry or RAG snapshot.

---

## 3. Execution & Verification Checklist

1. Extract `aisocbench-main.zip` into a working directory (keep the zip and `soc-playbooks/` read-only).
2. Copy/adapt `yara_scanner.py`, `sigma_matcher.py`, `playbook_rag.py`, `policy.py`, and `soc_classifier.joblib` into `backend/app/`.
3. Wire Stage-0 gatekeeper + 600s deduplication into `detection.py` / `ingest.py` / `workflow.py`.
4. Extend `citation_guard.py` in `ai-agents/analyst.py` & `verification` role.
5. Run all existing `backend/tests/` and `ai-agents/tests/`, plus `soc-test-report/run_benchmark.py` (must maintain **12/12** exact `tier/priority` accuracy and **100%** `P1/L3` recall).
