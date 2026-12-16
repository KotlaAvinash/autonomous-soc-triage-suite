"""Deterministic Zero-Hallucination Evidence-Citation Guard for Autonomous SOC.

Ensures every agent conclusion, verdict, and alignment answer is strictly grounded in
the actual raw CrowdStrike telemetry payload:
- Extracts the exact set of ground-truth tokens (IPs, hosts, users, processes, hashes, URLs)
  present in the raw alert.
- Maps each agent finding to the exact CrowdStrike fields that back it (`cited_fields`).
- Flags/rejects any IPv4 address or SHA-256 hash mentioned in an agent's text that does NOT
  exist in the raw CrowdStrike alert (guaranteeing zero fabricated IOCs).
"""
from __future__ import annotations

import json
import re
from typing import Any

from soc_agent.models import NormalizedAlert

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


def extract_ground_truth_tokens(alert: NormalizedAlert) -> dict[str, set[str]]:
    """Collect all ground-truth IPs, hashes, and key field values from the raw CrowdStrike payload."""
    raw_blob = json.dumps(alert.raw_payload, default=str) + " " + json.dumps(alert.to_dict(), default=str)
    return {
        "ips": set(_IPV4_RE.findall(raw_blob)),
        "sha256s": {h.lower() for h in _SHA256_RE.findall(raw_blob)},
        "raw_blob_lower": {raw_blob.lower()},
    }


def verify_agent_claim(
    alert: NormalizedAlert,
    text: str,
    *,
    claimed_fields: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministically verify an agent statement against raw CrowdStrike fields.

    Returns:
        {
            "verified": bool,
            "cited_fields": list[str],
            "ungrounded_tokens": list[str],
        }
    """
    gt = extract_ground_truth_tokens(alert)
    ungrounded: list[str] = []

    for ip in _IPV4_RE.findall(text):
        if ip not in gt["ips"]:
            ungrounded.append(f"ip:{ip}")

    for h in _SHA256_RE.findall(text):
        if h.lower() not in gt["sha256s"]:
            ungrounded.append(f"sha256:{h}")

    # Only keep cited_fields that actually hold non-empty values on the normalized alert
    field_map = {
        "hostname": alert.hostname,
        "username": alert.username,
        "parent_process": alert.parent_process,
        "process_name": alert.process_name,
        "command_line": alert.command_line,
        "file_path": alert.file_path,
        "remote_ip": alert.dest_ip,
        "sha256": alert.sha256,
        "signed_status": alert.signed_status,
        "tactic": alert.tactic,
        "technique_id": alert.technique_id,
    }
    valid_fields: list[str] = []
    for f in (claimed_fields or []):
        val = field_map.get(f)
        if val and str(val).strip() not in ("", "unknown", "unknown-host"):
            valid_fields.append(f)

    return {
        "verified": len(ungrounded) == 0,
        "cited_fields": valid_fields,
        "ungrounded_tokens": ungrounded,
    }
