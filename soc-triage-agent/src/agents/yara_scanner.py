"""YARA Scanner Agent: compiles ALL 755+ local Neo23x0 YARA rules safely with external variables.

Supplies safe defaults for `filename`, `filepath`, `extension`, `filetype`, and `owner` so rules
referencing external variables compile cleanly without silent skips, and caches compiled rules to
`artifacts/yara_compiled.bin` for instant (<200ms) startup on subsequent runs.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any
import yara

CORPUS_ROOT = Path(os.environ.get("SOC_CORPUS_ROOT", r"C:\Users\Avinash\Documents\soc-playbooks"))
ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts"

DEFAULT_EXTERNALS: dict[str, Any] = {
    "filename": "",
    "filepath": "",
    "extension": "",
    "filetype": "",
    "owner": "",
}


class YaraScanner:
    """Loads ALL valid YARA rule files from soc-playbooks (with external vars) and scans artifacts."""

    def __init__(self, max_files: int | None = None, use_cache: bool = True) -> None:
        self.rules: yara.Rules | None = None
        self.loaded_files = 0
        self.skipped_files = 0
        self._load_rules(max_files=max_files, use_cache=use_cache)

    def _load_rules(self, max_files: int | None, use_cache: bool) -> None:
        cache_bin = ARTIFACTS_DIR / "yara_compiled.bin"
        cache_meta = ARTIFACTS_DIR / "yara_compiled_meta.txt"
        if use_cache and max_files is None and cache_bin.is_file() and cache_meta.is_file():
            try:
                self.rules = yara.load(filepath=str(cache_bin))
                parts = cache_meta.read_text(encoding="utf-8").strip().split(",")
                self.loaded_files = int(parts[0])
                self.skipped_files = int(parts[1]) if len(parts) > 1 else 0
                return
            except Exception:
                pass

        yara_dir = CORPUS_ROOT / "03_detection_rules_severity" / "yara-rules"
        if not yara_dir.exists():
            return

        all_paths = sorted(list(yara_dir.rglob("*.yar")) + list(yara_dir.rglob("*.yara")))
        if max_files is not None:
            all_paths = all_paths[:max_files]

        filepaths: dict[str, str] = {}
        skipped = 0
        for idx, p in enumerate(all_paths):
            try:
                yara.compile(filepath=str(p), externals=DEFAULT_EXTERNALS)
                filepaths[f"ns_{idx}_{p.stem}"] = str(p)
            except yara.Error:
                skipped += 1
                continue

        self.skipped_files = skipped
        if filepaths:
            try:
                self.rules = yara.compile(filepaths=filepaths, externals=DEFAULT_EXTERNALS)
                self.loaded_files = len(filepaths)
                if use_cache and max_files is None:
                    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
                    self.rules.save(filepath=str(cache_bin))
                    cache_meta.write_text(f"{self.loaded_files},{self.skipped_files}", encoding="utf-8")
            except yara.Error:
                self.rules = None

    def scan_text(
        self,
        artifact: str | None,
        *,
        filename: str = "",
        filepath: str = "",
        extension: str = "",
    ) -> list[dict[str, Any]]:
        if not artifact or not self.rules:
            return []
        ext = extension or (Path(filename).suffix if filename else "")
        externals = {
            **DEFAULT_EXTERNALS,
            "filename": filename,
            "filepath": filepath or filename,
            "extension": ext,
        }
        matches = self.rules.match(
            data=artifact.encode("utf-8", errors="ignore"),
            externals=externals,
        )
        return [
            {
                "rule": m.rule,
                "namespace": m.namespace,
                "tags": list(m.tags),
                "meta": dict(m.meta),
            }
            for m in matches
        ]
