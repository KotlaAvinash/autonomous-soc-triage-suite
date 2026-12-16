# Defentra — Autonomous Multi-Agent SOC Architecture

This repository contains **strictly the standalone Multi-Agent SOC Architecture** (`multi_agent/`):

- **Dynamic Multi-Agent Team (`orchestrator.py`, `agents.py`, `comm_bus.py`)**: Non-fixed severity & trigger-driven scaling (3 to 11+ agents) with balanced per-lead domain sub-agent mapping (`Lead SOC Agent`, `Triage Categorization Lead`, `FP Validation Lead`).
- **Evidence-Citation Guard (`citation_guard.py`)**: Deterministic field-level grounding against raw CrowdStrike telemetry.
- **CrowdStrike Containment Agent (`containment.py`, `crowdstrike_client.py`)**: Agent-to-agent containment handshake (`contain` / `lift_containment`) via CrowdStrike Falcon API.
- **Anti-Exhaustion AI Harness (`harness.py`)**: 600s alert-storm deduplication, hourly AI budget cap, circuit breaker, and bounded sub-agent cap.
- **Self-Evolving SOC Engine (`evolution.py`)**: Closed-loop continuous learning with immutable 0% Critical FN safety lock and 1-click rollback.
- **Interactive Dashboard & Executive Reports (`web/index.html`, `reports.py`, `server.py`)**: Radial `Node Graph`, `Hierarchy View`, `Entity Graph` with animated data-flow arrows, 5-Act human-readable dialogue, and Word/PDF/MD report export.

## Quick Start

```powershell
cd multi_agent
python -m venv .venv
.\.venv\Scripts\pip install -e .
.\.venv\Scripts\soc-agent serve --port 8800
```
