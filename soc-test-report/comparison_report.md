# SOC Agent Before vs. After Test Report

**Target System:** `C:\Users\Avinash\Documents\Soc_agent`  
**Test Suite:** 12 diverse security alerts (`test_alerts.json`) + `pytest` (`tests/test_soc_platform.py`)  
**Pytest Status (After):** `2 passed in 2.53s` (`pytest_results.txt`)

---

## Summary Comparison

| Metric | Before Fixes (`before_results.json`) | After Fixes (`after_results.json`) |
| :--- | :--- | :--- |
| **Exact Tier + Priority Accuracy** | **7 / 12 (58.3%)** | **12 / 12 (100.0%)** |
| **Critical (`P1 / L3`) Recall** | 2 / 4 (50.0% — missed Ransomware & Exfiltration) | **4 / 4 (100.0%)** |
| **Unmatched `medium` Threats Auto-Closed as L1 FP** | 3 (`Cloud IAM`, `PsExec Lateral`, `Brute Force`) | **0** |
| **Duplicate Alert Suppression (`ALT-11-BENIGN-SCCM-DUP`)** | `dedup=False` (re-ran full pipeline) | **`dedup=True` (skipped duplicate execution)** |

---

## Per-Alert Before vs. After Results

| Alert ID | Expected | Before (Got) | After (Got) | Fix Applied |
| :--- | :--- | :--- | :--- | :--- |
| `ALT-01-RANSOM` | `L3 / P1` | **FAIL** `L2 / P2` (`True Positive`) | **PASS** `L3 / P1` (`True Positive`, `ransomware_impact`) | Added `ransomware_impact` signal & P1/L3 guardrail |
| `ALT-02-LSASS` | `L3 / P1` | **PASS** `L3 / P1` (`True Positive`) | **PASS** `L3 / P1` (`True Positive`, `credential_access`) | Preserved |
| `ALT-03-EXFIL` | `L3 / P1` | **FAIL** `L2 / P2` (`True Positive`) | **PASS** `L3 / P1` (`True Positive`, `data_exfiltration`) | Added `data_exfiltration` signal & P1/L3 guardrail |
| `ALT-04-C2` | `L3 / P1` | **PASS** `L3 / P1` (`True Positive`) | **PASS** `L3 / P1` (`True Positive`, `suspicious_execution`) | Preserved |
| `ALT-05-CLOUD-IAM` | `L2 / P2` | **FAIL** `L1 / P4` (`Benign Positive` -> `fp_close`) | **PASS** `L2 / P2` (`True Positive`, `cloud_iam`) | Added `cloud_iam_escalation` + fixed `medium` default verdict |
| `ALT-06-PHISH` | `L2 / P2` | **PASS** `L2 / P2` (`True Positive`) | **PASS** `L2 / P2` (`True Positive`, `suspicious_execution`) | Added `phishing_macro` signal |
| `ALT-07-SCHTASKS` | `L2 / P2` | **PASS** `L2 / P2` (`True Positive`) | **PASS** `L2 / P2` (`True Positive`, `persistence_c2`) | Preserved |
| `ALT-08-LATERAL` | `L2 / P2` | **FAIL** `L1 / P4` (`Benign Positive` -> `fp_close`) | **PASS** `L2 / P2` (`True Positive`, `lateral_movement`) | Added `lateral_movement` signal + fixed `medium` default |
| `ALT-09-BRUTE` | `L2 / P3` | **FAIL** `L1 / P4` (`Benign Positive` -> `fp_close`) | **PASS** `L2 / P3` (`True Positive`, `credential_access`) | Added `auth_bruteforce` signal + fixed `medium` default |
| `ALT-10-PORTSCAN` | `L1 / P4` | **PASS** `L1 / P4` (`Benign Positive`) | **PASS** `L1 / P4` (`Benign Positive`) | Preserved |
| `ALT-11-BENIGN-SCCM` | `L1 / P4` | **PASS** `L1 / P4` (`False Positive`) | **PASS** `L1 / P4` (`False Positive`, `benign_it_automation`) | Preserved |
| `ALT-11-BENIGN-SCCM-DUP` | `L1 / P4` (`dedup=True`) | **PASS** `L1 / P4` (`dedup=False`) | **PASS** `L1 / P4` (**`dedup=True`**) | Added `SOCStore.find_recent_duplicate` (600s window) |

---

## Artifacts Saved in `C:\Users\Avinash\Documents\soc-test report\`
- [test_alerts.json](file:///C:/Users/Avinash/Documents/soc-test%20report/test_alerts.json) — 12-alert test suite
- [before_results.json](file:///C:/Users/Avinash/Documents/soc-test%20report/before_results.json) — Raw BEFORE outputs (7/12)
- [after_results.json](file:///C:/Users/Avinash/Documents/soc-test%20report/after_results.json) — Raw AFTER outputs (12/12)
- [pytest_results.txt](file:///C:/Users/Avinash/Documents/soc-test%20report/pytest_results.txt) — `pytest -v` output (`2 passed in 2.53s`)
- [run_benchmark.py](file:///C:/Users/Avinash/Documents/soc-test%20report/run_benchmark.py) — Reproducible benchmark runner
- [comparison_report.md](file:///C:/Users/Avinash/Documents/soc-test%20report/comparison_report.md) — This report
