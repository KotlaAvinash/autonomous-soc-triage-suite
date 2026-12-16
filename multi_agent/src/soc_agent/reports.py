"""Executive Human-Readable SOC Incident Report Generator (Markdown, Word .docx, and PDF .pdf)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import docx
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from fpdf import FPDF

_XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_AGENT_NAMES: dict[str, str] = {
    "soc_supervisor": "SOC Supervisor",
    "lead_soc_agent": "Lead SOC Agent",
    "triage_lead": "Triage Categorization Lead",
    "fp_lead": "FP Validation Lead",
    "sub_payload_decoder": "Payload Decoder",
    "sub_process_tree": "Process Lineage Analyst",
    "sub_threat_intel": "Threat Intel Analyst",
    "sub_identity_impact": "Identity & Blast-Radius Analyst",
    "sub_persistence_hunter": "Persistence Hunter",
    "sub_lateral_movement": "Lateral Movement Hunter",
    "sub_priv_esc": "Privilege Escalation Auditor",
    "sub_containment_readiness": "Containment Readiness Analyst",
}

_KIND_VERBS: dict[str, str] = {
    "roundtable_discuss": "opened discussion with",
    "sub_deploy": "assigned specialist task to",
    "sub_discuss": "debated findings with",
    "sub_report_back": "reported verified findings to",
    "lead_report_back": "presented synthesized recommendation to",
    "supervisor_question": "challenged and cross-examined",
    "lead_answer": "answered with evidence to",
    "team_alignment": "confirmed final alignment with",
}

_THREAD_TITLES: dict[str, str] = {
    "core_roundtable": "Act 1 — Core SOC Team Roundtable Discussion",
    "sub_deployment": "Act 2 — Dynamic Specialist Sub-Agent Deployment",
    "sub_peer_discussion": "Act 3 — Sub-Agent Peer-to-Peer Debate & Correlation",
    "upward_reporting": "Act 4 — Upward Reporting to Lead & Supervisor",
    "supervisor_alignment": "Act 5 — Supervisor Cross-Examination & Final Decision",
}


def _human_agent(agent_id: str) -> str:
    return _AGENT_NAMES.get(agent_id, str(agent_id or "Agent").replace("_", " ").title())


def _plain(s: Any) -> str:
    """Strip markdown markers and control chars for clean human prose."""
    txt = _XML_BAD.sub("", str(s or ""))
    txt = txt.replace("**", "").replace("`", "")
    return " ".join(txt.split())


def _pdf_safe(s: Any) -> str:
    """Latin-1 safe text with long-token wrapping so Base64/paths never break PDF cells."""
    txt = _plain(s)
    txt = re.sub(r"(\S{62})", r"\1 ", txt)
    return txt.encode("latin-1", "replace").decode("latin-1")


def _extract_report_model(alert: dict[str, Any]) -> dict[str, Any]:
    """Assemble clean, human-readable structured sections shared by MD, DOCX, and PDF."""
    norm = alert.get("normalized") or {}
    plan = alert.get("deployment_plan") or {}
    aid = str(alert.get("alert_id") or "SOC-ALERT")
    verdict = str(alert.get("verdict") or "Under Review")
    tier = str(alert.get("tier") or "L2")
    priority = str(alert.get("priority") or "P2")
    severity = str(alert.get("severity") or "medium").upper()
    conf_pct = int(round(float(alert.get("confidence") or 0) * 100))
    host = str(alert.get("hostname") or norm.get("hostname") or "Unknown Host")
    user = str(alert.get("username") or norm.get("username") or "Unknown User")
    category = str(plan.get("alert_category") or "general_triage").replace("_", " ").title()

    exec_summary = (
        f"On endpoint {host} (account {user}), CrowdStrike raised alert \"{alert.get('title')}\". "
        f"Following multi-agent deliberation across {len(alert.get('agents') or [])} dynamically deployed SOC agents, "
        f"the team reached consensus on a verdict of {verdict} ({conf_pct}% confidence) and classified the incident "
        f"as {tier} / {priority} ({severity} severity)."
    )

    overview_rows = [
        ("Alert ID", aid),
        ("CrowdStrike External ID", str(alert.get("external_id") or "N/A")),
        ("Alert Title", str(alert.get("title") or "N/A")),
        ("Alert Category", category),
        ("SOC Tier / Priority", f"{tier} / {priority}"),
        ("Severity & Verdict", f"{severity} — {verdict} ({conf_pct}% confidence)"),
        ("Affected Endpoint", f"{host} ({norm.get('os_platform') or 'Endpoint'})"),
        ("Associated Account", user),
        ("MITRE ATT&CK", f"{alert.get('tactic') or 'N/A'} — {alert.get('technique_id') or 'N/A'} {norm.get('technique') or ''}".strip()),
    ]

    iocs = norm.get("iocs") or []
    ioc_text = ", ".join(f"{i.get('type')}: {i.get('value')}" for i in iocs[:10]) if iocs else "None observed in raw telemetry"

    telemetry_rows = [
        ("Parent Process", str(norm.get("parent_process") or "N/A")),
        ("Target Process", str(norm.get("process_name") or "N/A")),
        ("File Path", str(norm.get("file_path") or "N/A")),
        ("Command Line", str(norm.get("command_line") or "N/A")),
        ("Digital Signature", str(norm.get("signed_status") or "Unknown")),
        ("Extracted IOCs", ioc_text),
    ]

    agents_rows = [
        (
            str(ag.get("agent_name") or _human_agent(ag.get("agent_id", ""))),
            str(ag.get("tier") or "").replace("_", " ").title(),
            str(ag.get("status") or "completed").upper(),
            _plain(ag.get("output_summary") or ag.get("task_brief") or ""),
        )
        for ag in (alert.get("agents") or [])
    ]

    # Group dialogue by Act / Thread
    dialogue_acts: list[tuple[str, list[dict[str, Any]]]] = []
    cur_thread: str | None = None
    cur_items: list[dict[str, Any]] = []
    for m in (alert.get("messages") or []):
        meta = m.get("metadata") or {}
        th = str(meta.get("thread_id") or "general")
        if th != cur_thread:
            if cur_items:
                dialogue_acts.append((_THREAD_TITLES.get(cur_thread or "", "Investigation Dialogue"), cur_items))
            cur_thread = th
            cur_items = []
        cur_items.append({
            "speaker": _human_agent(str(m.get("from_agent") or "")),
            "recipient": _human_agent(str(m.get("to_agent") or "")),
            "verb": _KIND_VERBS.get(str(m.get("kind") or ""), "messaged"),
            "subject": _plain(m.get("subject") or ""),
            "body": _plain(m.get("body") or ""),
            "cited_fields": list(meta.get("cited_fields") or []),
            "ts_utc": str(m.get("ts_utc") or ""),
        })
    if cur_items:
        dialogue_acts.append((_THREAD_TITLES.get(cur_thread or "", "Investigation Dialogue"), cur_items))

    rem_rows = [
        (
            str(ra.get("title") or "Action"),
            str(ra.get("category") or "response").replace("_", " ").title(),
            str(ra.get("status") or "recommended").upper(),
            _plain(ra.get("command_or_steps") or ra.get("notes") or ""),
        )
        for ra in (alert.get("remediation_actions") or [])
    ]

    return {
        "alert_id": aid,
        "exec_summary": exec_summary,
        "overview_rows": overview_rows,
        "fp_rationale": _plain(alert.get("fp_rationale") or "No validation notes recorded."),
        "root_cause": _plain(alert.get("root_cause") or "No root-cause summary recorded."),
        "telemetry_rows": telemetry_rows,
        "deployment_rationale": _plain(plan.get("rationale") or "Dynamic SOC roster deployed based on alert triggers."),
        "agents_rows": agents_rows,
        "dialogue_acts": dialogue_acts,
        "rem_rows": rem_rows,
    }


def render_markdown_report(alert: dict[str, Any]) -> str:
    m = _extract_report_model(alert)
    lines = [
        f"# Defentra SOC Incident Report — {m['alert_id']}",
        "",
        "## Executive Summary",
        "",
        m["exec_summary"],
        "",
        "## 1. Alert & Endpoint Overview",
        "",
        "| Field | Value |",
        "| --- | --- |",
    ]
    for k, v in m["overview_rows"]:
        lines.append(f"| **{k}** | {v} |")

    lines += [
        "",
        "## 2. False-Positive vs. True-Positive Verification",
        "",
        m["fp_rationale"],
        "",
        "## 3. Root Cause & Technical Telemetry",
        "",
        m["root_cause"],
        "",
        "| Telemetry Field | Observed Value |",
        "| --- | --- |",
    ]
    for k, v in m["telemetry_rows"]:
        lines.append(f"| **{k}** | {v} |")

    lines += [
        "",
        "## 4. Dynamic Multi-Agent Team & Deliberation Dialogue",
        "",
        f"**Deployment Rationale:** {m['deployment_rationale']}",
        "",
        "| Agent | Tier | Status | Verified Outcome |",
        "| --- | --- | --- | --- |",
    ]
    for name, tier, status, out in m["agents_rows"]:
        lines.append(f"| **{name}** | {tier} | {status} | {out} |")

    lines += ["", "### Agent Deliberation & Decision Dialogue", ""]
    for act_title, items in m["dialogue_acts"]:
        lines += [f"#### {act_title}", ""]
        for it in items:
            cites = f" *(Cited Telemetry: {', '.join(it['cited_fields'])})*" if it["cited_fields"] else ""
            lines.append(f"- **{it['speaker']}** {it['verb']} **{it['recipient']}** — *\"{it['subject']}\"*")
            lines.append(f"  {it['body']}{cites}")
        lines.append("")

    lines += [
        "## 5. Recommended Containment & Remediation Playbook",
        "",
        "| Action | Category | Status | Execution Steps |",
        "| --- | --- | --- | --- |",
    ]
    for title, cat, status, steps in m["rem_rows"]:
        lines.append(f"| **{title}** | {cat} | {status} | {steps} |")
    lines.append("")
    return "\n".join(lines)


def _shade_cell(cell: Any, hex_color: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hex_color)
    cell._tc.get_or_add_tcPr().append(shd)


def _add_docx_table(doc: docx.Document, headers: list[str], rows: list[tuple[str, ...]], col_widths: list[float]) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"
    for i, h_text in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.width = Inches(col_widths[i])
        _shade_cell(cell, "1B365D")
        p = cell.paragraphs[0]
        p.paragraph_format.space_before = Pt(3)
        p.paragraph_format.space_after = Pt(3)
        run = p.add_run(h_text)
        run.bold = True
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor(255, 255, 255)
    for r_idx, row_vals in enumerate(rows, start=1):
        bg = "F8FAFC" if r_idx % 2 == 0 else "FFFFFF"
        for c_idx, val in enumerate(row_vals):
            cell = table.rows[r_idx].cells[c_idx]
            cell.width = Inches(col_widths[c_idx])
            _shade_cell(cell, bg)
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(3)
            p.paragraph_format.space_after = Pt(3)
            run = p.add_run(_XML_BAD.sub("", str(val or "")))
            run.bold = (c_idx == 0)
            run.font.size = Pt(9)
            run.font.color.rgb = RGBColor(30, 41, 59)


class _ReportPDF(FPDF):
    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, f"Defentra SOC Incident Report  |  Page {self.page_no()}", align="C")


def generate_soc_reports(alert: dict[str, Any], out_dir: Path) -> list[Path]:
    aid = str(alert.get("alert_id") or "SOC-ALERT")
    out_dir = Path(out_dir) / aid
    out_dir.mkdir(parents=True, exist_ok=True)

    m = _extract_report_model(alert)
    md_text = render_markdown_report(alert)
    md_path = out_dir / f"{aid}_report.md"
    md_path.write_text(md_text, encoding="utf-8")

    # ---- Word (.docx) ----
    docx_path = out_dir / f"{aid}_report.docx"
    doc = docx.Document()
    for sec in doc.sections:
        sec.top_margin = Inches(0.65)
        sec.bottom_margin = Inches(0.65)
        sec.left_margin = Inches(0.65)
        sec.right_margin = Inches(0.65)

    h1 = doc.add_heading(f"Defentra SOC Incident Report — {aid}", level=1)
    for r in h1.runs:
        r.font.color.rgb = RGBColor(27, 54, 93)

    def _h2(text: str) -> None:
        h = doc.add_heading(text, level=2)
        for r in h.runs:
            r.font.color.rgb = RGBColor(37, 99, 235)

    _h2("Executive Summary")
    p = doc.add_paragraph(m["exec_summary"])
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.runs[0].font.size = Pt(10)

    _h2("1. Alert & Endpoint Overview")
    _add_docx_table(doc, ["Field", "Value"], m["overview_rows"], [2.1, 5.1])

    _h2("2. False-Positive vs. True-Positive Verification")
    p = doc.add_paragraph(m["fp_rationale"])
    p.runs[0].font.size = Pt(10)

    _h2("3. Root Cause & Technical Telemetry")
    p = doc.add_paragraph(m["root_cause"])
    p.runs[0].font.size = Pt(10)
    _add_docx_table(doc, ["Telemetry Field", "Observed Value"], m["telemetry_rows"], [1.9, 5.3])

    _h2("4. Dynamic Multi-Agent Team & Deliberation Dialogue")
    p = doc.add_paragraph(f"Deployment Rationale: {m['deployment_rationale']}")
    p.runs[0].font.size = Pt(9.5)
    _add_docx_table(doc, ["Agent", "Tier", "Status", "Verified Outcome"], m["agents_rows"], [1.6, 0.9, 0.9, 3.8])

    for act_title, items in m["dialogue_acts"]:
        h3 = doc.add_heading(act_title, level=3)
        for r in h3.runs:
            r.font.color.rgb = RGBColor(15, 23, 42)
        for it in items:
            bp = doc.add_paragraph(style="List Bullet")
            bp.paragraph_format.space_after = Pt(4)
            r_who = bp.add_run(f"{it['speaker']} {it['verb']} {it['recipient']} — \"{it['subject']}\"\n")
            r_who.bold = True
            r_who.font.size = Pt(9.5)
            r_body = bp.add_run(it["body"])
            r_body.font.size = Pt(9.5)
            if it["cited_fields"]:
                r_cit = bp.add_run(f"  [Cited Telemetry: {', '.join(it['cited_fields'])}]")
                r_cit.italic = True
                r_cit.font.size = Pt(8.5)
                r_cit.font.color.rgb = RGBColor(16, 125, 90)

    _h2("5. Recommended Containment & Remediation Playbook")
    _add_docx_table(doc, ["Action", "Category", "Status", "Execution Steps"], m["rem_rows"], [1.9, 1.0, 0.9, 3.4])
    doc.save(str(docx_path))

    # ---- PDF (.pdf) ----
    pdf_path = out_dir / f"{aid}_report.pdf"
    pdf = _ReportPDF()
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    # Header Banner
    pdf.set_fill_color(27, 54, 93)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(pdf.epw, 11, _pdf_safe(f"  Defentra SOC Incident Report — {aid}"), fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    def _pdf_section(title: str) -> None:
        pdf.ln(2)
        pdf.set_x(pdf.l_margin)
        pdf.set_fill_color(239, 246, 255)
        pdf.set_text_color(27, 54, 93)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(pdf.epw, 7, _pdf_safe(f"  {title}"), fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.5)

    def _pdf_kv(rows: list[tuple[str, str]]) -> None:
        for k, v in rows:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(pdf.epw, 4.8, _pdf_safe(f"{k}: {v}"))
        pdf.ln(1)

    _pdf_section("Executive Summary")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(pdf.epw, 5, _pdf_safe(m["exec_summary"]))

    _pdf_section("1. Alert & Endpoint Overview")
    _pdf_kv(m["overview_rows"])

    _pdf_section("2. False-Positive vs. True-Positive Verification")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(pdf.epw, 5, _pdf_safe(m["fp_rationale"]))

    _pdf_section("3. Root Cause & Technical Telemetry")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(pdf.epw, 5, _pdf_safe(m["root_cause"]))
    pdf.ln(1)
    _pdf_kv(m["telemetry_rows"])

    _pdf_section("4. Dynamic Multi-Agent Team & Deliberation Dialogue")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(51, 65, 85)
    pdf.multi_cell(pdf.epw, 4.8, _pdf_safe(f"Deployment Rationale: {m['deployment_rationale']}"))
    pdf.ln(1)
    for name, tier, status, out in m["agents_rows"]:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(pdf.epw, 4.6, _pdf_safe(f"- {name} [{tier} | {status}]: {out}"))

    for act_title, items in m["dialogue_acts"]:
        pdf.ln(1.5)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(37, 99, 235)
        pdf.multi_cell(pdf.epw, 5, _pdf_safe(act_title))
        for it in items:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 8.8)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(pdf.epw, 4.5, _pdf_safe(f"  {it['speaker']} {it['verb']} {it['recipient']} — \"{it['subject']}\""))
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8.8)
            pdf.set_text_color(51, 65, 85)
            cites = f" [Cited Telemetry: {', '.join(it['cited_fields'])}]" if it["cited_fields"] else ""
            pdf.multi_cell(pdf.epw, 4.4, _pdf_safe(f"  {it['body']}{cites}"))

    _pdf_section("5. Recommended Containment & Remediation Playbook")
    for title, cat, status, steps in m["rem_rows"]:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(pdf.epw, 4.6, _pdf_safe(f"- [{status}] {title} ({cat})"))
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(pdf.epw, 4.4, _pdf_safe(f"  {steps}"))

    pdf.output(str(pdf_path))
    return [md_path, docx_path, pdf_path]
