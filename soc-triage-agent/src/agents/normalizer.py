"""Normalizer Agent: converts heterogeneous SIEM/EDR/YARA/Sigma alerts into canonical text & metadata."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from src.etl.build_corpus import extract_mitre_tags


@dataclass
class NormalizedAlert:
    alert_id: str
    source: str
    rule_title: str
    description: str
    asset_criticality: str
    mitre_techniques: list[str] = field(default_factory=list)
    raw_payload: dict[str, Any] = field(default_factory=dict)
    artifact_text: str | None = None
    canonical_text: str = ""


def normalize_alert(payload: dict[str, Any]) -> NormalizedAlert:
    alert_id = str(payload.get("alert_id") or payload.get("id") or "INC-UNKNOWN")
    source = str(payload.get("source") or payload.get("product") or "siem").strip()
    rule_title = str(payload.get("rule_title") or payload.get("title") or payload.get("rule_name") or "").strip()
    description = str(payload.get("description") or payload.get("message") or payload.get("raw_log") or "").strip()
    asset_criticality = str(payload.get("asset_criticality") or "medium").strip().lower()
    artifact_text = payload.get("artifact_text") or payload.get("payload_sample")

    tags = payload.get("tags") or payload.get("mitre_techniques") or []
    if isinstance(tags, str):
        tags = [tags]
    mitre = extract_mitre_tags([str(t) for t in tags], f"{rule_title} {description}")

    parts = [f"[{source.upper()}]"]
    if rule_title:
        parts.append(f"{rule_title}.")
    if description:
        parts.append(description)
    if mitre:
        parts.append(f"MITRE: {' '.join(mitre)}.")
    if payload.get("host"):
        parts.append(f"Host: {payload['host']}.")
    if payload.get("user"):
        parts.append(f"User: {payload['user']}.")

    return NormalizedAlert(
        alert_id=alert_id,
        source=source,
        rule_title=rule_title,
        description=description,
        asset_criticality=asset_criticality,
        mitre_techniques=mitre,
        raw_payload=payload,
        artifact_text=artifact_text,
        canonical_text=" ".join(parts),
    )
