"""Live pySigma Correlation Agent: parses local Sigma rules via pySigma and matches structured events.

Uses `sigma.rule.SigmaRule.from_yaml` to validate & extract structured detection fields from
`03_detection_rules_severity/sigma-rules/rules` (Windows, Linux, Cloud), caches the compact matcher
index to `artifacts/sigma_matcher_index.joblib`, and evaluates incoming structured log events in
milliseconds!
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import joblib
from sigma.rule import SigmaRule
from sigma.types import SigmaString

CORPUS_ROOT = Path(os.environ.get("SOC_CORPUS_ROOT", r"C:\Users\Avinash\Documents\soc-playbooks"))
ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts"


def _extract_detection_clauses(rule: SigmaRule) -> list[tuple[str, list[str], bool]]:
    """Extract (field_name_lower, [needle_substrings_lower], require_all) clauses from pySigma AST."""
    clauses: list[tuple[str, list[str], bool]] = []
    for det_name, det in (rule.detection.detections or {}).items():
        if det_name.lower().startswith("filter"):
            continue
        for item in det.detection_items:
            if hasattr(item, "detection_items"):
                sub_items = item.detection_items
            else:
                sub_items = [item]
            for si in sub_items:
                field = (getattr(si, "field", None) or "").lower()
                vals = getattr(si, "value", None) or []
                mods = {getattr(m, "__name__", str(m)).lower() for m in (getattr(si, "modifiers", None) or [])}
                require_all = any("all" in m for m in mods)
                needles: list[str] = []
                for v in vals:
                    s = str(v).strip().lower().strip("*")
                    if len(s) >= 3:
                        needles.append(s)
                if needles:
                    clauses.append((field, needles[:12], require_all))
    return clauses[:8]


class SigmaMatcher:
    """pySigma-backed live event matcher over Windows, Linux, and Cloud Sigma rules."""

    def __init__(self, max_rules: int = 800, use_cache: bool = True) -> None:
        self.rules: list[dict[str, Any]] = []
        self._load_rules(max_rules=max_rules, use_cache=use_cache)

    @property
    def loaded_rules(self) -> int:
        return len(self.rules)

    def _load_rules(self, max_rules: int, use_cache: bool) -> None:
        cache_path = ARTIFACTS_DIR / "sigma_matcher_index.joblib"
        if use_cache and cache_path.is_file():
            try:
                cached = joblib.load(cache_path)
                if isinstance(cached, list) and len(cached) > 0:
                    self.rules = cached
                    return
            except Exception:
                pass

        sigma_dir = CORPUS_ROOT / "03_detection_rules_severity" / "sigma-rules" / "rules"
        if not sigma_dir.exists():
            return

        # Prioritize high-signal Windows, Linux, and Cloud rules
        priority_dirs = [
            sigma_dir / "windows" / "process_creation",
            sigma_dir / "windows" / "powershell",
            sigma_dir / "linux",
            sigma_dir / "cloud",
        ]
        candidate_files: list[Path] = []
        seen: set[Path] = set()
        for d in priority_dirs:
            if d.is_dir():
                for p in sorted(d.rglob("*.yml")):
                    if p not in seen:
                        seen.add(p)
                        candidate_files.append(p)
        if len(candidate_files) < max_rules:
            for p in sorted(sigma_dir.rglob("*.yml")):
                if p not in seen:
                    seen.add(p)
                    candidate_files.append(p)
                if len(candidate_files) >= max_rules * 2:
                    break

        parsed: list[dict[str, Any]] = []
        for p in candidate_files:
            if len(parsed) >= max_rules:
                break
            try:
                raw_yaml = p.read_text(encoding="utf-8", errors="ignore")
                rule = SigmaRule.from_yaml(raw_yaml)
                clauses = _extract_detection_clauses(rule)
                if not clauses:
                    continue
                tags = [str(t) for t in (rule.tags or [])]
                parsed.append({
                    "id": str(rule.id or p.stem),
                    "title": str(rule.title),
                    "level": str(rule.level.name.lower() if rule.level else "medium"),
                    "product": str(rule.logsource.product or "generic").lower(),
                    "category": str(rule.logsource.category or "").lower(),
                    "tags": tags,
                    "clauses": clauses,
                })
            except Exception:
                continue

        self.rules = parsed
        if use_cache and parsed:
            ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
            joblib.dump(parsed, cache_path)

    def match_event(self, event: dict[str, Any], *, max_matches: int = 8) -> list[dict[str, Any]]:
        """Match a structured Windows/Linux/Cloud log event dict against parsed pySigma rules."""
        if not event or not self.rules:
            return []

        event_lower = {str(k).lower(): str(v).lower() for k, v in event.items() if v is not None}
        full_blob = " ".join(event_lower.values())
        if len(full_blob.strip()) < 6:
            return []

        ev_product = str(event_lower.get("product") or event_lower.get("os") or "").lower()
        matches: list[dict[str, Any]] = []

        for r in self.rules:
            if ev_product and r["product"] not in ("generic", ev_product):
                continue
            all_clauses_ok = True
            for field, needles, require_all in r["clauses"]:
                haystack = event_lower.get(field, full_blob) if field else full_blob
                if require_all:
                    ok = all(n in haystack for n in needles)
                else:
                    ok = any(n in haystack for n in needles)
                if not ok:
                    all_clauses_ok = False
                    break
            if all_clauses_ok:
                matches.append({
                    "rule_id": r["id"],
                    "title": r["title"],
                    "level": r["level"],
                    "product": r["product"],
                    "tags": r["tags"],
                })
                if len(matches) >= max_matches:
                    break
        return matches
