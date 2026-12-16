---
name: crowdstrike-agentic-soc
description: Run and integrate the Autonomous Agentic SOC Platform for CrowdStrike Falcon alerts — dynamic multi-agent deployment, L1/L2/L3 & P1-P4 segregation, False Positive validation, root-cause process tree analysis, CrowdStrike containment playbooks, and REST/SSE dashboard integration.
---

# CrowdStrike Agentic SOC Workflow Skill

Use this skill whenever ingesting, triaging, categorizing, or integrating **CrowdStrike Falcon** alerts/logs with the Autonomous Agentic SOC platform at `C:\Users\Avinash\Documents\Soc_agent`.

## Architecture & Agent Deployment Path
1. **CrowdStrike Ingestion (`POST /api/ingest/crowdstrike`):** Normalizes CrowdStrike Falcon v2 Alerts, Detects (`behaviors[]`), and Event Streams into a unified telemetry schema with deterministic IOC extraction.
2. **Dynamic Supervisor Planning (`SOCOrchestrator._plan_deployment`):** Evaluates tactic, severity, command-line risk, and IOCs to dynamically decide how many and which specialist agents to deploy:
   - `l1_triage` — Initial alert triage, MITRE ATT&CK mapping, behavioral risk scoring.
   - `threat_intel` — External IP/URL/SHA-256 enrichment (deployed when network/hash IOCs or high/critical severity exist).
   - `root_cause` — Process lineage (`Parent -> Target`), Base64 PowerShell decoding, blast-radius analysis.
   - `fp_validator` — Adversarial True Positive vs. Benign Positive vs. False Positive validation (checks signed Microsoft/IT tools, SCCM/Intune parent lineage, maintenance baselines).
   - `remediation` — CrowdStrike Falcon host containment / RTR kill / identity reset / IOC blocking (for TP) or scoped IOA exclusion & auto-closure (for FP).
   - `report_writer` — Compiles executive MD, Word (`.docx`), and PDF SOC incident reports.
3. **Inter-Agent Communication & Logging:** Every thinking step, task delegation, peer handoff, FP challenge, and consensus vote is persisted to SQLite (`data/soc.db`), appended to `data/logs/<alert_id>.jsonl`, and streamed live via SSE (`/api/stream` and `/api/alerts/{id}/stream`).

## Dashboard Integration API (CORS-Enabled)
- `POST /api/ingest/crowdstrike` — Webhook receiver for CrowdStrike Falcon alert JSON (single object or array)
- `GET /api/alerts?tier=L3&priority=P1&verdict=True+Positive` — Segregated alert queue
- `GET /api/alerts/{id}` — Full alert detail, verdict, root cause, deployed agents, messages, and remediations
- `GET /api/alerts/{id}/graph` — Agent Deployment Path & Communication Graph (`nodes` + `edges`)
- `GET /api/alerts/{id}/stream` — Real-time SSE stream for live dashboard updates
- `POST /api/alerts/{id}/remediate` — Approve/execute a remediation or FP suppression action
- `GET /api/alerts/{id}/report?format=docx|pdf|md` — Download executive SOC report
- `POST /api/webhooks/register` — Register external dashboard webhook URL to receive push callbacks on `soc.alert.triaged`
