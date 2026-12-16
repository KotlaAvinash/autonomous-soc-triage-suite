"""External Benchmark Evaluation Script against 05_datasets/cti-bench & 05_datasets/cybersoceval-data."""
from __future__ import annotations

import csv
import json
import os
from pathlib import Path
from typing import Any

from pypdf import PdfReader

from src.agents.pipeline import ARTIFACTS_DIR, SOCTriagePipeline

CORPUS_ROOT = Path(os.environ.get("SOC_CORPUS_ROOT", r"C:\Users\Avinash\Documents\soc-playbooks"))


def evaluate_benchmarks() -> dict[str, Any]:
    pipe = SOCTriagePipeline(load_yara=False, load_sigma=False)
    results: dict[str, Any] = {}

    # 1. cti-bench/data/cti-vsp.tsv
    vsp_path = CORPUS_ROOT / "05_datasets" / "cti-bench" / "data" / "cti-vsp.tsv"
    if vsp_path.is_file():
        evaluated, escalated_l2_l3, crit_to_l1 = 0, 0, 0
        with vsp_path.open("r", encoding="utf-8", errors="ignore") as fh:
            for row in csv.DictReader(fh, delimiter="\t"):
                if evaluated >= 100:
                    break
                desc = (row.get("Description") or row.get("Prompt") or "").strip()
                gt = str(row.get("GT") or "").upper()
                if not desc:
                    continue
                is_crit = "C:H/I:H/A:H" in gt and "AV:N/AC:L/PR:N/UI:N" in gt
                out = pipe.triage({
                    "alert_id": f"CTI-VSP-{evaluated:03d}",
                    "source": "cti_bench",
                    "rule_title": f"CVE Vulnerability ({row.get('URL', 'advisory')})",
                    "description": desc[:700],
                    "asset_criticality": "critical" if is_crit else "high",
                })
                evaluated += 1
                if out["routing"]["escalate_to"] in ("L2", "L3"):
                    escalated_l2_l3 += 1
                if is_crit and out["routing"]["escalate_to"] == "L1":
                    crit_to_l1 += 1
        results["cti_bench_vsp"] = {
            "samples_evaluated": evaluated,
            "escalated_to_l2_or_l3": escalated_l2_l3,
            "critical_misrouted_to_l1": crit_to_l1,
        }

    # 2. cybersoceval-data/data/crowdstrike-reports/*.pdf
    cs_dir = CORPUS_ROOT / "05_datasets" / "cybersoceval-data" / "data" / "crowdstrike-reports"
    if cs_dir.is_dir():
        rows = []
        for pdf_p in sorted(cs_dir.glob("*.pdf"))[:8]:
            try:
                txt = (PdfReader(str(pdf_p)).pages[0].extract_text() or "")[:900]
            except Exception:
                continue
            out = pipe.triage({
                "alert_id": f"CS-{pdf_p.stem[:14]}",
                "source": "cybersoceval_crowdstrike",
                "rule_title": f"CrowdStrike Adversary Report: {pdf_p.stem}",
                "description": txt,
                "asset_criticality": "critical",
            })
            rows.append({
                "report": pdf_p.name,
                "alert_type": out["classification"]["alert_type"],
                "severity": out["classification"]["severity"],
                "priority": out["classification"]["priority"],
                "escalate_to": out["routing"]["escalate_to"],
            })
        results["cybersoceval_crowdstrike_reports"] = {
            "reports_evaluated": len(rows),
            "all_escalated_l2_or_l3": all(r["escalate_to"] in ("L2", "L3") for r in rows),
            "samples": rows,
        }

    out_path = ARTIFACTS_DIR / "benchmark_eval.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return results


if __name__ == "__main__":
    evaluate_benchmarks()
