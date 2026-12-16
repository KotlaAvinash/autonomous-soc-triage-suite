"""Playbook RAG Retriever: retrieves top matching IR playbooks & ATC RE&CT response actions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts"


class PlaybookRetriever:
    def __init__(self, index_path: Path | None = None) -> None:
        path = index_path or (ARTIFACTS_DIR / "playbook_index.json")
        self.playbooks: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
        corpus = [
            f"{pb.get('title', '')} {pb.get('alert_type', '')} {' '.join(pb.get('mitre_techniques', []))} {pb.get('summary', '')}"
            for pb in self.playbooks
        ]
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=20000, stop_words="english")
        self.matrix = self.vectorizer.fit_transform(corpus) if corpus else None

    def retrieve(self, query_text: str, alert_type: str = "", top_k: int = 3) -> list[dict[str, Any]]:
        if self.matrix is None or not self.playbooks:
            return []
        q_vec = self.vectorizer.transform([f"{alert_type} {query_text}"])
        sims = cosine_similarity(q_vec, self.matrix).ravel()
        top_idx = sims.argsort()[::-1][:top_k]
        results = []
        for idx in top_idx:
            pb = self.playbooks[int(idx)]
            results.append(
                {
                    "id": pb["id"],
                    "source": pb["source"],
                    "title": pb["title"],
                    "score": round(float(sims[idx]), 4),
                    "path": pb["path"],
                    "actions_preview": pb.get("actions") or pb.get("summary", "")[:300],
                }
            )
        return results
