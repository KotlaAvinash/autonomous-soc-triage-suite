"""Build unified training dataset (JSONL) and playbook RAG index from soc-playbooks."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
import yaml

from src.etl.policy import apply_escalation_policy, normalize_severity

CORPUS_ROOT = Path(os.environ.get("SOC_CORPUS_ROOT", r"C:\Users\Avinash\Documents\soc-playbooks"))
ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "artifacts"

YARA_RULE_RE = re.compile(
    r"rule\s+(?P<name>[A-Za-z0-9_]+)(?:\s*:\s*(?P<tags>[^{]+))?\s*\{(?P<body>.*?)\n\}",
    re.DOTALL,
)
YARA_META_KV_RE = re.compile(r'^\s*([A-Za-z0-9_]+)\s*=\s*(?:"([^"]*)"|(\d+))', re.MULTILINE)


def infer_alert_type(text: str, tags: list[str] | None = None, source_path: str = "") -> str:
    """Map rule/playbook metadata and text into canonical SOC alert types."""
    combined = f"{text} {' '.join(tags or [])} {source_path}".lower()
    if any(k in combined for k in ("ransom", "lockbit", "blackcat", "ryuk", "vssadmin", "shadow copy")):
        return "Ransomware / Impact"
    if any(k in combined for k in ("phish", "spearphish", "bec", "spoof", "t1566")):
        return "Phishing / Social Engineering"
    if any(k in combined for k in ("mimikatz", "lsass", "credential", "kerberoast", "dcsync", "t1003", "t1110", "brute")):
        return "Credential Access / Brute Force"
    if any(k in combined for k in ("exfil", "t1048", "t1041", "data_loss", "dataloss")):
        return "Data Exfiltration"
    if any(k in combined for k in ("lateral", "psexec", "wmiexec", "rdp", "t1021", "pass-the-hash")):
        return "Lateral Movement"
    if any(k in combined for k in ("powershell", "cmd", "script", "t1059", "mshta", "rundll32", "execution")):
        return "Execution / Living-off-the-Land"
    if any(k in combined for k in ("persist", "scheduled task", "registry", "run key", "service", "t1053", "t1547")):
        return "Persistence"
    if any(k in combined for k in ("priv", "uac", "sudo", "token", "t1548", "t1068")):
        return "Privilege Escalation"
    if any(k in combined for k in ("c2", "beacon", "cobalt", "webshell", "backdoor", "rat", "apt", "trojan")):
        return "Malware / C2 / APT"
    if any(k in combined for k in ("aws", "iam", "s3", "ec2", "azure", "entra", "cloud", "k8s")):
        return "Cloud / Identity Threat"
    if any(k in combined for k in ("scan", "recon", "nmap", "discovery", "t1046", "t1087")):
        return "Reconnaissance / Discovery"
    return "Suspicious Activity / Policy Violation"


def infer_decision_action(alert_type: str, escalate_to: str, triage_verdict: str, text: str = "") -> str:
    """Canonical autonomous response action learned directly from IR playbooks & SOAR workflows."""
    if escalate_to == "L1" and triage_verdict in ("False Positive", "Benign Positive"):
        return "autonomous_enrich_and_close"
    if escalate_to == "L3" or alert_type in ("Ransomware / Impact", "Data Exfiltration"):
        return "war_room_isolate_and_forensics"
    if alert_type in ("Credential Access / Brute Force", "Cloud / Identity Threat", "Privilege Escalation"):
        return "revoke_credentials_and_iam"
    if alert_type == "Phishing / Social Engineering":
        return "purge_phishing_and_block"
    if alert_type in ("Persistence", "Lateral Movement"):
        return "remove_persistence_and_hunt"
    if alert_type in ("Malware / C2 / APT", "Execution / Living-off-the-Land"):
        return "isolate_host_and_terminate"
    if alert_type == "Reconnaissance / Discovery" or "block" in text.lower():
        return "block_network_indicator"
    return "autonomous_enrich_and_close" if escalate_to == "L1" else "isolate_host_and_terminate"


def extract_mitre_tags(tags: list[str] | None, text: str = "") -> list[str]:
    found = set()
    for t in tags or []:
        m = re.search(r"(T\d{4}(?:\.\d{3})?)", str(t), re.IGNORECASE)
        if m:
            found.add(m.group(1).upper())
    for m in re.finditer(r"\b(T\d{4}(?:\.\d{3})?)\b", text):
        found.add(m.group(1).upper())
    return sorted(found)


def parse_sigma_rules(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    sigma_dir = root / "03_detection_rules_severity" / "sigma-rules" / "rules"
    if not sigma_dir.exists():
        return records

    for path in sigma_dir.rglob("*.yml"):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(doc, dict) or "title" not in doc:
            continue

        title = str(doc.get("title", "")).strip()
        desc = str(doc.get("description", "")).strip()
        level = str(doc.get("level", "medium")).strip()
        tags = [str(x) for x in (doc.get("tags") or [])]
        logsource = doc.get("logsource") or {}
        product = logsource.get("product", "generic")
        service = logsource.get("service", "")
        fps = doc.get("falsepositives") or []

        text = f"[SIGMA] {title}. {desc} Product: {product} {service}. Tags: {' '.join(tags)}."
        sev = normalize_severity(level)
        mitre = extract_mitre_tags(tags, text)
        alert_type = infer_alert_type(text, tags, str(path))
        verdict = "Benign Positive" if (sev in ("Informational", "Low") and fps) else "True Positive"
        policy = apply_escalation_policy(text=text, severity=sev, triage_verdict=verdict)

        records.append(
            {
                "id": f"sigma:{doc.get('id', path.stem)}",
                "source": "sigma",
                "rule_title": title,
                "text": text,
                "mitre_techniques": mitre,
                "alert_type": alert_type,
                "triage_verdict": verdict,
                "severity": policy.severity,
                "priority": policy.priority,
                "escalate_to": policy.escalate_to,
                "automation_mode": policy.automation_mode,
                "sla": policy.sla,
            }
        )
        # Synthesize grounded Benign/False Positive example from Sigma's falsepositives metadata
        fp_clean = [str(x).strip() for x in fps if str(x).strip() and str(x).strip().lower() not in ("unknown", "none", "unlikely")]
        if fp_clean:
            fp_note = "; ".join(fp_clean[:2])
            fp_verdict = "Benign Positive" if any(k in fp_note.lower() for k in ("admin", "legitimate", "authorized", "script", "maintenance")) else "False Positive"
            fp_text = f"[SIGMA_FP] {title}. Verified benign/false-positive context: {fp_note}. Product: {product} {service}. Allowlisted baseline activity."
            fp_policy = apply_escalation_policy(text=fp_text, severity="Low", triage_verdict=fp_verdict)
            records.append(
                {
                    "id": f"sigma_fp:{doc.get('id', path.stem)}",
                    "source": "sigma_fp",
                    "rule_title": f"{title} [Verified {fp_verdict}]",
                    "text": fp_text,
                    "mitre_techniques": mitre,
                    "alert_type": alert_type,
                    "triage_verdict": fp_verdict,
                    "severity": fp_policy.severity,
                    "priority": fp_policy.priority,
                    "escalate_to": fp_policy.escalate_to,
                    "automation_mode": fp_policy.automation_mode,
                    "sla": fp_policy.sla,
                }
            )
    return records


def parse_yara_rules(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    yara_dir = root / "03_detection_rules_severity" / "yara-rules"
    if not yara_dir.exists():
        return records

    for path in list(yara_dir.rglob("*.yar")) + list(yara_dir.rglob("*.yara")):
        content = path.read_text(encoding="utf-8", errors="ignore")
        for match in YARA_RULE_RE.finditer(content):
            rule_name = match.group("name")
            tags_raw = (match.group("tags") or "").strip()
            body = match.group("body")
            meta_dict: dict[str, str] = {}
            for km in YARA_META_KV_RE.finditer(body[:1500]):
                meta_dict[km.group(1).lower()] = km.group(2) if km.group(2) is not None else (km.group(3) or "")

            desc = meta_dict.get("description", "")
            score_str = meta_dict.get("score", "")
            score = int(score_str) if score_str.isdigit() else None
            # Infer score from filename if missing
            if score is None:
                fn = path.name.lower()
                if fn.startswith(("apt_", "crime_", "ransom", "expl_")):
                    score = 75
                elif fn.startswith(("mal_", "webshell", "gen_")):
                    score = 60
                else:
                    score = 45

            sev = normalize_severity(None, risk_score=score)
            text = f"[YARA] Rule {rule_name} ({path.name}). {desc} Tags: {tags_raw}."
            alert_type = infer_alert_type(text, [tags_raw], str(path))
            mitre = extract_mitre_tags([tags_raw], text)
            policy = apply_escalation_policy(text=text, severity=sev, triage_verdict="True Positive")

            records.append(
                {
                    "id": f"yara:{path.stem}:{rule_name}",
                    "source": "yara",
                    "rule_title": rule_name,
                    "text": text,
                    "mitre_techniques": mitre,
                    "alert_type": alert_type,
                    "triage_verdict": "True Positive",
                    "severity": policy.severity,
                    "priority": policy.priority,
                    "escalate_to": policy.escalate_to,
                    "automation_mode": policy.automation_mode,
                    "sla": policy.sla,
                }
            )
    return records


def parse_elastic_rules(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    elastic_dir = root / "03_detection_rules_severity" / "elastic-detection-rules" / "rules"
    if not elastic_dir.exists():
        return records

    try:
        import tomllib
    except ImportError:
        return records

    for path in elastic_dir.rglob("*.toml"):
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        rule = doc.get("rule") or {}
        name = str(rule.get("name", "")).strip()
        if not name:
            continue
        desc = str(rule.get("description", "")).strip()
        sev_raw = rule.get("severity")
        risk_score = rule.get("risk_score")
        tags = [str(x) for x in (rule.get("tags") or [])]
        threats = rule.get("threat") or []
        mitre_list = []
        for th in threats:
            for tech in th.get("technique") or []:
                if isinstance(tech, dict) and tech.get("id"):
                    mitre_list.append(str(tech["id"]).upper())

        text = f"[ELASTIC] {name}. {desc} Tags: {' '.join(tags)}."
        sev = normalize_severity(sev_raw, risk_score)
        alert_type = infer_alert_type(text, tags + mitre_list, str(path))
        policy = apply_escalation_policy(text=text, severity=sev, triage_verdict="True Positive")

        records.append(
            {
                "id": f"elastic:{rule.get('rule_id', path.stem)}",
                "source": "elastic",
                "rule_title": name,
                "text": text,
                "mitre_techniques": sorted(set(mitre_list)),
                "alert_type": alert_type,
                "triage_verdict": "True Positive",
                "severity": policy.severity,
                "priority": policy.priority,
                "escalate_to": policy.escalate_to,
                "automation_mode": policy.automation_mode,
                "sla": policy.sla,
            }
        )
    return records


def parse_splunk_detections(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    splunk_dir = root / "03_detection_rules_severity" / "splunk-security-content" / "detections"
    if not splunk_dir.exists():
        return records

    for path in splunk_dir.rglob("*.yml"):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(doc, dict) or "name" not in doc:
            continue

        name = str(doc.get("name", "")).strip()
        desc = str(doc.get("description", "")).strip()
        tags = doc.get("tags") or {}
        if not isinstance(tags, dict):
            tags = {}
        mitre = [str(x).upper() for x in (tags.get("mitre_attack_id") or [])]
        stories = [str(x) for x in (tags.get("analytic_story") or [])]
        risk_score = tags.get("risk_score")
        confidence = tags.get("confidence", 50)
        impact = tags.get("impact", 50)
        if risk_score is None and isinstance(confidence, (int, float)) and isinstance(impact, (int, float)):
            risk_score = (float(confidence) * float(impact)) / 100.0

        text = f"[SPLUNK] {name}. {desc} Stories: {' '.join(stories)}."
        sev = normalize_severity(None, risk_score=risk_score)
        alert_type = infer_alert_type(text, mitre + stories, str(path))
        policy = apply_escalation_policy(text=text, severity=sev, triage_verdict="True Positive")

        records.append(
            {
                "id": f"splunk:{doc.get('id', path.stem)}",
                "source": "splunk",
                "rule_title": name,
                "text": text,
                "mitre_techniques": sorted(set(mitre)),
                "alert_type": alert_type,
                "triage_verdict": "True Positive",
                "severity": policy.severity,
                "priority": policy.priority,
                "escalate_to": policy.escalate_to,
                "automation_mode": policy.automation_mode,
                "sla": policy.sla,
            }
        )
    return records


def build_playbook_index(root: Path) -> list[dict[str, Any]]:
    """Index IR playbooks, ATC RE&CT actions, and escalation docs for RAG retrieval."""
    playbooks: list[dict[str, Any]] = []

    # 1. ATC RE&CT YAML actions & playbooks
    react_dir = root / "01_ir_playbooks" / "atc-react"
    if react_dir.exists():
        for path in react_dir.rglob("*.yml"):
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
            if not isinstance(doc, dict) or "title" not in doc:
                continue
            title = str(doc.get("title", ""))
            desc = str(doc.get("description", ""))
            pb_id = str(doc.get("id", path.stem))
            steps = doc.get("workflow") or doc.get("response_actions") or []
            if isinstance(steps, list):
                steps_text = "; ".join(str(s) for s in steps[:10])
            else:
                steps_text = str(steps)[:500]
            playbooks.append(
                {
                    "id": pb_id,
                    "source": "atc-react",
                    "title": title,
                    "alert_type": infer_alert_type(f"{title} {desc}", None, str(path)),
                    "mitre_techniques": extract_mitre_tags(None, f"{title} {desc}"),
                    "summary": desc[:400],
                    "actions": steps_text[:600],
                    "path": str(path.relative_to(root)),
                }
            )

    # 2. Markdown IR Playbooks & Escalation Docs
    md_dirs = [
        ("cert-sg-irm", root / "01_ir_playbooks" / "cert-sg-irm"),
        ("socfortress", root / "01_ir_playbooks" / "socfortress-playbooks"),
        ("guardsight", root / "01_ir_playbooks" / "guardsight-battle-cards"),
        ("aws-ir", root / "01_ir_playbooks" / "aws-customer-playbook-framework"),
        ("austinsonger", root / "01_ir_playbooks" / "austinsonger-incident-playbook"),
        ("wazuh-soc", root / "04_escalation_frameworks" / "wazuh-soc-enterprise"),
        ("pagerduty-ir", root / "04_escalation_frameworks" / "pagerduty-ir-docs"),
    ]
    for src_name, d in md_dirs:
        if not d.exists():
            continue
        for path in d.rglob("*.md"):
            if path.name.lower() in ("readme.md", "contributing.md", "license.md"):
                continue
            try:
                raw = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if len(raw) < 100:
                continue
            first_line = next((ln.lstrip("# ").strip() for ln in raw.splitlines() if ln.strip()), path.stem)
            playbooks.append(
                {
                    "id": f"{src_name}:{path.stem}",
                    "source": src_name,
                    "title": first_line[:140],
                    "alert_type": infer_alert_type(f"{first_line} {raw[:800]}", None, str(path)),
                    "mitre_techniques": extract_mitre_tags(None, raw[:2000]),
                    "summary": re.sub(r"\s+", " ", raw[:500]).strip(),
                    "actions": re.sub(r"\s+", " ", raw[500:1300]).strip(),
                    "path": str(path.relative_to(root)),
                }
            )
    return playbooks


def parse_opensec_chat(root: Path, max_rows: int = 5000) -> list[dict[str, Any]]:
    """Parse 05_datasets/soc-triage-opensec-chat/train.jsonl for balanced TP/BP/FP triage records."""
    records: list[dict[str, Any]] = []
    p = root / "05_datasets" / "soc-triage-opensec-chat" / "train.jsonl"
    if not p.is_file():
        return records

    decision_map = {
        "malicious": "True Positive",
        "true_positive": "True Positive",
        "escalate": "True Positive",
        "suspicious": "True Positive",
        "benign_positive": "Benign Positive",
        "benign": "Benign Positive",
        "expected": "Benign Positive",
        "false_positive": "False Positive",
        "noise": "False Positive",
    }
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        for idx, line in enumerate(fh):
            if len(records) >= max_rows:
                break
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                msgs = row.get("messages") or []
                user_msg = next((m["content"] for m in msgs if m.get("role") == "user"), "")
                asst_msg = next((m["content"] for m in msgs if m.get("role") == "assistant"), "")
                asst = json.loads(asst_msg)
                dec_raw = str(asst.get("decision") or "").lower().strip()
                verdict = decision_map.get(dec_raw)
                if not verdict:
                    continue
                sev_m = re.search(r'"severity"\s*:\s*"([^"]+)"', user_msg)
                crit_m = re.search(r'"criticality"\s*:\s*"([^"]+)"', user_msg)
                title_m = re.search(r'"(?:rule_name|title|alert_name|event_type)"\s*:\s*"([^"]+)"', user_msg)
                raw_sev = normalize_severity(sev_m.group(1) if sev_m else "medium")
                asset_crit = (crit_m.group(1) if crit_m else "medium").lower()
                title = title_m.group(1) if title_m else f"OpenSec SOC Alert ({dec_raw})"
                rationale = str(asst.get("rationale") or "")
                text = f"[OPENSEC] {title}. Severity: {raw_sev}. Asset criticality: {asset_crit}. Context: {user_msg[:500]}. Rationale: {rationale}."
                mitre = extract_mitre_tags(None, text)
                alert_type = infer_alert_type(text, mitre)
                policy = apply_escalation_policy(
                    text=text,
                    severity=raw_sev,
                    triage_verdict=verdict,
                    asset_criticality=asset_crit if asset_crit in ("low", "medium", "high", "critical") else "medium",
                )
                records.append(
                    {
                        "id": f"opensec:{idx}",
                        "source": "opensec_chat",
                        "rule_title": title,
                        "text": text,
                        "mitre_techniques": mitre,
                        "alert_type": alert_type,
                        "triage_verdict": verdict,
                        "severity": policy.severity,
                        "priority": policy.priority,
                        "escalate_to": policy.escalate_to,
                        "automation_mode": policy.automation_mode,
                        "sla": policy.sla,
                    }
                )
            except Exception:
                continue
    return records


def parse_ctibench_vsp(root: Path, max_rows: int = 800) -> list[dict[str, Any]]:
    """Parse 05_datasets/cti-bench/data/cti-vsp.tsv into severity-labeled vulnerability alert records."""
    import csv

    records: list[dict[str, Any]] = []
    p = root / "05_datasets" / "cti-bench" / "data" / "cti-vsp.tsv"
    if not p.is_file():
        return records
    with p.open("r", encoding="utf-8", errors="ignore") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        for idx, row in enumerate(reader):
            if len(records) >= max_rows:
                break
            desc = (row.get("Description") or row.get("Prompt") or "").strip()
            gt = str(row.get("GT") or "").upper()
            if not desc:
                continue
            if "C:H/I:H/A:H" in gt and "AV:N/AC:L/PR:N/UI:N" in gt:
                sev = "Critical"
            elif "C:H" in gt or "I:H" in gt or "A:H" in gt:
                sev = "High"
            elif "C:L" in gt or "I:L" in gt:
                sev = "Medium"
            else:
                sev = "Low"
            title = f"CTI-Bench Vulnerability Advisory ({row.get('URL', f'CVE-{idx}')})"
            text = f"[CTIBENCH] {title}. CVSS: {gt}. {desc[:600]}"
            mitre = extract_mitre_tags(None, text)
            alert_type = infer_alert_type(text, mitre)
            policy = apply_escalation_policy(text=text, severity=sev, triage_verdict="True Positive")
            records.append(
                {
                    "id": f"ctibench_vsp:{idx}",
                    "source": "cti_bench",
                    "rule_title": title,
                    "text": text,
                    "mitre_techniques": mitre,
                    "alert_type": alert_type,
                    "triage_verdict": "True Positive",
                    "severity": policy.severity,
                    "priority": policy.priority,
                    "escalate_to": policy.escalate_to,
                    "automation_mode": policy.automation_mode,
                    "sla": policy.sla,
                }
            )
    return records


def parse_playbooks_and_soar_for_training(root: Path, max_soar: int = 1200) -> list[dict[str, Any]]:
    """Convert 01_ir_playbooks, 02_soar_workflows, and 04_escalation_frameworks directly into
    labeled training records so the ML model learns autonomous triage & response decisions from them.
    """
    records: list[dict[str, Any]] = []

    # 1. All indexed IR playbooks & escalation docs (atc-react, cert-sg-irm, socfortress, guardsight, aws-ir, austinsonger, pagerduty, wazuh)
    playbooks = build_playbook_index(root)
    for pb in playbooks:
        text = f"[PLAYBOOK:{pb['source']}] {pb['title']}. {pb['summary']} Actions: {pb['actions']}"
        src_low = pb["source"].lower()
        if src_low in ("cert-sg-irm", "pagerduty-ir") or pb["alert_type"] in ("Ransomware / Impact", "Data Exfiltration"):
            raw_sev = "Critical"
        elif src_low in ("atc-react", "socfortress", "guardsight", "aws-ir", "austinsonger"):
            raw_sev = "High"
        else:
            raw_sev = "Medium"
        policy = apply_escalation_policy(text=text, severity=raw_sev, triage_verdict="True Positive")
        records.append({
            "id": f"train_pb:{pb['id']}",
            "source": f"playbook_{pb['source']}",
            "rule_title": pb["title"],
            "text": text,
            "mitre_techniques": pb.get("mitre_techniques") or [],
            "alert_type": pb["alert_type"],
            "triage_verdict": "True Positive",
            "severity": policy.severity,
            "priority": policy.priority,
            "escalate_to": policy.escalate_to,
            "automation_mode": policy.automation_mode,
            "sla": policy.sla,
            "decision_action": infer_decision_action(pb["alert_type"], policy.escalate_to, "True Positive", text),
        })

    # 2. CISA PDF Playbook pages
    cisa_pdf = root / "01_ir_playbooks" / "CISA_Incident_Vulnerability_Response_Playbooks.pdf"
    if cisa_pdf.is_file():
        try:
            from pypdf import PdfReader
            reader = PdfReader(str(cisa_pdf))
            for idx, page in enumerate(reader.pages[:35], start=1):
                txt = (page.extract_text() or "").strip()
                if len(txt) < 120:
                    continue
                text = f"[PLAYBOOK:CISA] CISA Incident Response Playbook Page {idx}. {txt[:900]}"
                atype = infer_alert_type(text)
                policy = apply_escalation_policy(text=text, severity="Critical", triage_verdict="True Positive")
                records.append({
                    "id": f"train_cisa:p{idx}",
                    "source": "playbook_cisa",
                    "rule_title": f"CISA Incident Response Playbook Page {idx}",
                    "text": text,
                    "mitre_techniques": extract_mitre_tags(None, text),
                    "alert_type": atype,
                    "triage_verdict": "True Positive",
                    "severity": policy.severity,
                    "priority": policy.priority,
                    "escalate_to": policy.escalate_to,
                    "automation_mode": policy.automation_mode,
                    "sla": policy.sla,
                    "decision_action": infer_decision_action(atype, policy.escalate_to, "True Positive", text),
                })
        except Exception:
            pass

    # 3. 02_soar_workflows (Azure Sentinel, Cortex XSOAR, Splunk SOAR)
    soar_root = root / "02_soar_workflows"
    if soar_root.is_dir():
        per_repo = max(150, max_soar // 3)
        for repo_dir in sorted(d for d in soar_root.iterdir() if d.is_dir()):
            added = 0
            for p in sorted(repo_dir.rglob("*")):
                if added >= per_repo:
                    break
                if not p.is_file() or ".git" in p.parts or p.suffix.lower() not in (".md", ".yml", ".yaml", ".json"):
                    continue
                if p.stat().st_size > 260_000:
                    continue
                try:
                    raw = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                if len(raw.strip()) < 80:
                    continue
                title = p.stem.replace("_", " ").replace("-", " ").title()[:140]
                text = f"[SOAR:{repo_dir.name}] {title}. {' '.join(raw.split())[:800]}"
                atype = infer_alert_type(text, None, str(p))
                is_enrich = any(k in title.lower() for k in ("enrich", "lookup", "get ", "close", "notify", "tag"))
                verdict = "Benign Positive" if is_enrich else "True Positive"
                raw_sev = "Low" if is_enrich else "Medium"
                policy = apply_escalation_policy(text=text, severity=raw_sev, triage_verdict=verdict)
                records.append({
                    "id": f"train_soar:{repo_dir.name}:{p.stem[:32]}",
                    "source": f"soar_{repo_dir.name}",
                    "rule_title": title,
                    "text": text,
                    "mitre_techniques": extract_mitre_tags(None, text),
                    "alert_type": atype,
                    "triage_verdict": verdict,
                    "severity": policy.severity,
                    "priority": policy.priority,
                    "escalate_to": policy.escalate_to,
                    "automation_mode": policy.automation_mode,
                    "sla": policy.sla,
                    "decision_action": infer_decision_action(atype, policy.escalate_to, verdict, text),
                })
                added += 1

    return records


def main() -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Building corpus from: {CORPUS_ROOT}")

    sigma_recs = parse_sigma_rules(CORPUS_ROOT)
    yara_recs = parse_yara_rules(CORPUS_ROOT)
    elastic_recs = parse_elastic_rules(CORPUS_ROOT)
    splunk_recs = parse_splunk_detections(CORPUS_ROOT)
    opensec_recs = parse_opensec_chat(CORPUS_ROOT)
    ctibench_recs = parse_ctibench_vsp(CORPUS_ROOT)
    playbook_soar_recs = parse_playbooks_and_soar_for_training(CORPUS_ROOT)
    all_records = sigma_recs + yara_recs + elastic_recs + splunk_recs + opensec_recs + ctibench_recs + playbook_soar_recs

    # Ensure every training record has a learned autonomous `decision_action` label
    for rec in all_records:
        if "decision_action" not in rec:
            rec["decision_action"] = infer_decision_action(
                rec["alert_type"], rec["escalate_to"], rec["triage_verdict"], rec["text"],
            )

    out_jsonl = ARTIFACTS_DIR / "training_data.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for rec in all_records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    playbooks = build_playbook_index(CORPUS_ROOT)
    out_pb = ARTIFACTS_DIR / "playbook_index.json"
    out_pb.write_text(json.dumps(playbooks, indent=2, ensure_ascii=False), encoding="utf-8")

    print(
        f"Done! Records: sigma={len(sigma_recs)}, yara={len(yara_recs)}, "
        f"elastic={len(elastic_recs)}, splunk={len(splunk_recs)}, "
        f"opensec={len(opensec_recs)}, ctibench={len(ctibench_recs)}, "
        f"playbooks_soar={len(playbook_soar_recs)} -> total={len(all_records)}"
    )
    print(f"Playbooks indexed: {len(playbooks)} -> {out_pb}")


if __name__ == "__main__":
    main()
