"""Reproducible 12-alert benchmark runner for Soc_agent."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from soc_agent.models import normalize_crowdstrike_alert
from soc_agent.orchestrator import SOCOrchestrator
from soc_agent.store import SOCStore

REPORT_DIR = Path(r"C:\Users\Avinash\Documents\soc-test report")


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) > 1 else "before"
    alerts = json.loads((REPORT_DIR / "test_alerts.json").read_text(encoding="utf-8-sig"))

    td = tempfile.mkdtemp(prefix=f"soc_{phase}_")
    store = SOCStore(Path(td))
    orch = SOCOrchestrator(store)

    results = []
    for a in alerts:
        res = orch.run_sync(normalize_crowdstrike_alert(a))
        dedup = bool(res.get("deduplicated", False))
        results.append(
            {
                "id": a["id"],
                "expected_tier": a["expected_tier"],
                "expected_priority": a["expected_priority"],
                "actual_tier": res["tier"],
                "actual_priority": res["priority"],
                "actual_severity": res["severity"],
                "actual_verdict": res["verdict"],
                "category": (res.get("deployment_plan") or {}).get("alert_category", ""),
                "agent_count": (res.get("deployment_plan") or {}).get("agent_count", 0),
                "remediations": [r["action_id"] for r in (res.get("remediation_actions") or [])],
                "matched_playbooks": res.get("matched_playbooks", []),
                "tier_match": res["tier"] == a["expected_tier"],
                "priority_match": res["priority"] == a["expected_priority"],
                "deduplicated": dedup,
            }
        )

    out_path = REPORT_DIR / f"{phase}_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    passed = sum(1 for r in results if r["tier_match"] and r["priority_match"])
    print(f"{phase.upper()}_RUN_DONE: {passed}/{len(results)} exact tier+priority matches")
    for r in results:
        status = "PASS" if (r["tier_match"] and r["priority_match"]) else "FAIL"
        print(
            f"{status} | {r['id']:22s} | exp={r['expected_tier']}/{r['expected_priority']} "
            f"| got={r['actual_tier']}/{r['actual_priority']} ({r['actual_verdict']}) "
            f"| dedup={r['deduplicated']} | cat={r['category']}"
        )


if __name__ == "__main__":
    main()
