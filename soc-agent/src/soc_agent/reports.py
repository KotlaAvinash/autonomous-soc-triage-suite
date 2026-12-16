"""Executive SOC Incident Report generator (Markdown, Word .docx, and PDF .pdf)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import docx
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor
from fpdf import FPDF


_XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(s: Any) -> str:
    txt = _XML_BAD.sub("", str(s or ""))
    txt = re.sub(r"(\S{65})", r"\1 ", txt)
    return txt.encode("latin-1", "replace").decode("latin-1")


def render_markdown_report(alert: dict[str, Any]) -> str:
    norm = alert.get("normalized") or {}
    plan = alert.get("deployment_plan") or {}
    lines = [
        f"# Autonomous SOC Incident Report — {alert.get('alert_id')}",
        "",
        "## 1. Executive Categorization & Verdict",
        "",
        f"- **Alert Title:** {alert.get('title')}",
        f"- **CrowdStrike ID:** `{alert.get('external_id')}`",
        f"- **SOC Tier:** `{alert.get('tier')}` | **Severity:** `{str(alert.get('severity', '')).upper()}` | **Priority:** `{alert.get('priority')}`",
        f"- **Final Verdict:** **{alert.get('verdict')}** ({int(float(alert.get('confidence', 0)) * 100)}% confidence)",
        f"- **Host / User:** `{alert.get('hostname')}` ({norm.get('os_platform', 'Endpoint')}) / `{alert.get('username')}`",
        f"- **MITRE ATT&CK:** `{alert.get('tactic')}` — `{alert.get('technique_id') or 'N/A'}` ({norm.get('technique', '')})",
        "",
        "## 2. False-Positive vs. True-Positive Validation",
        "",
        alert.get("fp_rationale") or "No validation notes recorded.",
        "",
        "## 3. Root Cause & Process Tree Analysis",
        "",
        alert.get("root_cause") or "No root-cause summary recorded.",
        "",
        f"- **Parent Process:** `{norm.get('parent_process') or 'N/A'}`",
        f"- **Target Process:** `{norm.get('process_name') or 'N/A'}`",
        f"- **File Path:** `{norm.get('file_path') or 'N/A'}`",
        f"- **Command Line:** `{norm.get('command_line') or 'N/A'}`",
        "",
        "## 4. Dynamic Agent Deployment Path & Deliberation Log",
        "",
        f"**Supervisor Deployment Rationale:** {plan.get('rationale', 'Standard SOC roster.')}",
        "",
    ]
    for ag in alert.get("agents") or []:
        lines.append(f"- **{ag['agent_name']}** (`{ag['role']}`, `{ag['status']}`): {ag.get('output_summary') or ag.get('task_brief')}")
    lines += ["", "### Inter-Agent Communication Transcript", ""]
    for m in alert.get("messages") or []:
        lines.append(f"- `{m['ts_utc']}` **{m['from_agent']} -> {m['to_agent']}** [{m['kind']}] *{m['subject']}*: {m['body']}")

    lines += ["", "## 5. Recommended Containment & Remediation Playbook", ""]
    for ra in alert.get("remediation_actions") or []:
        lines.append(f"- **[{str(ra['status']).upper()}] {ra['title']}** (`{ra['category']}`): {ra['notes']}")
    lines.append("")
    return "\n".join(lines)


def generate_soc_reports(alert: dict[str, Any], out_dir: Path) -> list[Path]:
    aid = str(alert.get("alert_id") or "SOC-ALERT")
    out_dir = Path(out_dir) / aid
    out_dir.mkdir(parents=True, exist_ok=True)
    md_text = render_markdown_report(alert)

    md_path = out_dir / f"{aid}_report.md"
    md_path.write_text(md_text, encoding="utf-8")

    # Word .docx
    docx_path = out_dir / f"{aid}_report.docx"
    doc = docx.Document()
    for sec in doc.sections:
        sec.left_margin = Inches(0.75)
        sec.right_margin = Inches(0.75)
    for line in md_text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("# "):
            h = doc.add_heading(_XML_BAD.sub("", s[2:]), level=1)
            for r in h.runs:
                r.font.color.rgb = RGBColor(27, 54, 93)
        elif s.startswith("## "):
            h = doc.add_heading(_XML_BAD.sub("", s[3:]), level=2)
            for r in h.runs:
                r.font.color.rgb = RGBColor(37, 99, 235)
        elif s.startswith("### "):
            doc.add_heading(_XML_BAD.sub("", s[4:]), level=3)
        elif s.startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.add_run(_XML_BAD.sub("", s[2:].replace("**", "").replace("`", "")))
        else:
            p = doc.add_paragraph(_XML_BAD.sub("", s.replace("**", "").replace("`", "")))
            p.runs[0].font.size = Pt(10)
    doc.save(str(docx_path))

    # PDF .pdf
    pdf_path = out_dir / f"{aid}_report.pdf"
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()
    for line in md_text.splitlines():
        s = line.strip()
        if not s:
            pdf.ln(2)
            continue
        clean_s = _clean(s.replace("**", "").replace("`", "").replace("*", ""))
        pdf.set_x(pdf.l_margin)
        if s.startswith("# "):
            pdf.set_font("Helvetica", "B", 15)
            pdf.set_text_color(27, 54, 93)
            pdf.multi_cell(pdf.epw, 7, clean_s[2:])
            pdf.ln(2)
        elif s.startswith("## "):
            pdf.set_font("Helvetica", "B", 12)
            pdf.set_text_color(37, 99, 235)
            pdf.multi_cell(pdf.epw, 6, clean_s[3:])
            pdf.ln(1)
        elif s.startswith("### "):
            pdf.set_font("Helvetica", "B", 10.5)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(pdf.epw, 5.5, clean_s[4:])
        else:
            pdf.set_font("Helvetica", "", 9.5)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(pdf.epw, 4.8, clean_s)
    pdf.output(str(pdf_path))
    return [md_path, docx_path, pdf_path]
