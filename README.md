# Autonomous SOC Triage & Escalation Suite

Unified private repository containing:
- **`soc-agent/`**: Multi-agent CrowdStrike SOC platform with P1–P4 / L1–L3 guardrails, ransomware/cloud-IAM/exfiltration/lateral-movement detection, 600s sliding-window deduplication, and citation guard (`pytest`: 2/2 passing, 12-alert benchmark: 12/12).
- **`soc-triage-agent/`**: ML + YARA + Sigma + Playbook RAG triage engine (`build_corpus.py`, `train_classifier.py`, `yara_scanner.py`, `playbook_rag.py`, FastAPI `/triage`).
- **`soc-test-report/`**: Before (7/12) vs. After (12/12) 12-alert benchmark results, `test_alerts.json`, `pytest_results.txt`, and `comparison_report.md`.
