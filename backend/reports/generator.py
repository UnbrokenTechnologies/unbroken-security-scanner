"""Security Audit Report Generator supporting PDF, XLSX, CSV, HTML, JSON, SARIF, CycloneDX, and SPDX."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.scanner_engine.analyzers.sca_analyzer import extract_dependencies, generate_cyclonedx_sbom, generate_spdx_sbom
from backend.security.crypto import sha256_file


def generate_sarif(project: dict[str, Any], scan: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules = {}
    results = []
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {"text": f["remediation_summary"]},
            }
        loc_list = []
        for af in f.get("affected_files", []):
            loc_list.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": af["file_path"]},
                        "region": {"startLine": af.get("start_line") or 1},
                    }
                }
            )
        results.append(
            {
                "ruleId": rid,
                "level": level_map.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": loc_list,
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Unbroken Security Scanner",
                        "organization": "Unbroken Technologies",
                        "version": "1.0.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_report(
    fmt: str,
    output_path: Path,
    project: dict[str, Any],
    source: dict[str, Any] | None,
    scan: dict[str, Any],
    score: dict[str, Any] | None,
    findings: list[dict[str, Any]],
    jobs: list[dict[str, Any]],
    template: dict[str, Any] | None = None,
) -> dict[str, Any]:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    company = (template or {}).get("company_name") or "Unbroken Technologies"
    disclaimer = (template or {}).get("disclaimer_text") or (
        "DISCLAIMER: Automated scanning does not guarantee complete security or formal regulatory compliance."
    )
    audit_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    score_val = score.get("assessment_score") if score else None
    coverage_val = score.get("scan_coverage", 0.0) if score else 0.0
    gate_status = score.get("release_gate_status", "blocked_insufficient_evidence") if score else "blocked_insufficient_evidence"

    untested_jobs = [j for j in jobs if j["status"] in ("skipped", "unsupported", "failed")]

    if fmt == "json":
        payload = {
            "vendor": company,
            "project": project,
            "source": source,
            "audit_date": audit_date,
            "scan": scan,
            "security_score": score,
            "findings": findings,
            "jobs": jobs,
            "limitations_and_untested": untested_jobs,
            "disclaimer": disclaimer,
        }
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    elif fmt == "sarif":
        sarif = generate_sarif(project, scan, findings)
        output_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")

    elif fmt in ("cyclonedx", "spdx"):
        ws = Path(source["local_workspace_path"]) if source and source.get("local_workspace_path") else None
        deps = extract_dependencies(ws) if ws and ws.exists() else []
        sbom = generate_cyclonedx_sbom(project["name"], deps) if fmt == "cyclonedx" else generate_spdx_sbom(project["name"], deps)
        output_path.write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    elif fmt == "csv":
        with output_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["ID", "Title", "Severity", "CVSS", "Category", "Scanner", "Rule", "CWE", "CVE", "OWASP", "Status", "Files", "Remediation"])
            for f in findings:
                files = "; ".join(af["file_path"] for af in f.get("affected_files", []))
                writer.writerow([
                    f["id"], f["title"], f["severity"], f.get("cvss_score") or "", f["category"],
                    f["scanner_name"], f["rule_id"], f.get("cwe_id") or "", f.get("cve_id") or "",
                    f.get("owasp_category") or "", f["status"], files, f["remediation_summary"],
                ])

    elif fmt == "xlsx":
        wb = Workbook()
        ws_sum = wb.active
        ws_sum.title = "Executive Summary"
        header_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
        header_font = Font(color="FFFFFF", bold=True)

        rows = [
            ("Report Vendor", company),
            ("Project Name", project["name"]),
            ("Commit SHA", (source or {}).get("commit_sha") or "N/A"),
            ("Audit Date", audit_date),
            ("Scan Mode", scan["mode"]),
            ("Scan Status", scan["status"]),
            ("Assessment Score", str(score_val) if score_val is not None else "Insufficient Evidence"),
            ("Scan Coverage", f"{coverage_val}%"),
            ("Release Gate", gate_status),
            ("Total Findings", len(findings)),
            ("Disclaimer", disclaimer),
        ]
        for r_idx, (k, v) in enumerate(rows, start=1):
            ws_sum.cell(row=r_idx, column=1, value=k).font = Font(bold=True)
            ws_sum.cell(row=r_idx, column=2, value=v)

        ws_f = wb.create_sheet("Findings")
        headers = ["ID", "Severity", "Title", "Category", "Scanner", "Rule", "CWE", "CVE", "OWASP", "Status", "Files", "Remediation"]
        for c_idx, h in enumerate(headers, start=1):
            cell = ws_f.cell(row=1, column=c_idx, value=h)
            cell.fill = header_fill
            cell.font = header_font
        for r_idx, f in enumerate(findings, start=2):
            files = "; ".join(af["file_path"] for af in f.get("affected_files", []))
            vals = [f["id"], f["severity"], f["title"], f["category"], f["scanner_name"], f["rule_id"], f.get("cwe_id") or "", f.get("cve_id") or "", f.get("owasp_category") or "", f["status"], files, f["remediation_summary"]]
            for c_idx, val in enumerate(vals, start=1):
                ws_f.cell(row=r_idx, column=c_idx, value=val)

        ws_jobs = wb.create_sheet("Scanner Coverage")
        j_headers = ["Scanner", "Module", "Status", "Applicable", "Passed", "Failed", "Untested", "Notes"]
        for c_idx, h in enumerate(j_headers, start=1):
            cell = ws_jobs.cell(row=1, column=c_idx, value=h)
            cell.fill = header_fill
            cell.font = header_font
        for r_idx, j in enumerate(jobs, start=2):
            vals = [j["scanner_name"], j["module_name"], j["status"], j["checks_applicable"], j["checks_passed"], j["checks_failed"], j["checks_untested"], j.get("error_message") or ""]
            for c_idx, val in enumerate(vals, start=1):
                ws_jobs.cell(row=r_idx, column=c_idx, value=val)

        wb.save(output_path)

    elif fmt == "html":
        finding_rows = "".join(
            f"<tr><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['title'])}</td>"
            f"<td>{html.escape(f['category'])}</td><td>{html.escape(f.get('cwe_id') or '-')}</td>"
            f"<td>{html.escape(f['status'])}</td><td>{html.escape(f['remediation_summary'])}</td></tr>"
            for f in findings
        )
        doc_html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Security Audit Report - {html.escape(project['name'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#0f172a;background:#f8fafc}}
.card{{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:20px;margin-bottom:20px}}
table{{width:100%;border-collapse:collapse}}th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:13px}}
th{{background:#0f172a;color:#fff}}</style></head>
<body>
<div class="card"><h1>{html.escape(company)} — Security Audit Report</h1>
<p><strong>Project:</strong> {html.escape(project['name'])} | <strong>Audit Date:</strong> {audit_date} | <strong>Commit:</strong> {html.escape((source or {}).get('commit_sha') or 'N/A')}</p>
<p><strong>Assessment Score:</strong> {score_val if score_val is not None else 'Insufficient Evidence'} | <strong>Scan Coverage:</strong> {coverage_val}% | <strong>Release Gate:</strong> {gate_status}</p>
<p><em>{html.escape(disclaimer)}</em></p></div>
<div class="card"><h2>Detailed Findings ({len(findings)})</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>CWE</th><th>Status</th><th>Remediation</th></tr></thead>
<tbody>{finding_rows or '<tr><td colspan="6">No automated findings reported.</td></tr>'}</tbody></table></div>
</body></html>"""
        output_path.write_text(doc_html, encoding="utf-8")

    elif fmt == "pdf":
        doc = SimpleDocTemplate(str(output_path), pagesize=letter)
        styles = getSampleStyleSheet()
        story = [
            Paragraph(f"<b>{company} — Security Audit Report</b>", styles["Title"]),
            Spacer(1, 8),
            Paragraph(f"<b>Project:</b> {html.escape(project['name'])} | <b>Date:</b> {audit_date}", styles["Normal"]),
            Paragraph(
                f"<b>Score:</b> {score_val if score_val is not None else 'Insufficient Evidence'} | "
                f"<b>Coverage:</b> {coverage_val}% | <b>Release Gate:</b> {gate_status}",
                styles["Normal"],
            ),
            Spacer(1, 10),
            Paragraph(f"<i>{html.escape(disclaimer)}</i>", styles["Normal"]),
            Spacer(1, 14),
            Paragraph(f"<b>Detailed Findings ({len(findings)})</b>", styles["Heading2"]),
        ]
        table_data = [["Severity", "Title", "Category", "CWE", "Status"]]
        for f in findings[:120]:
            table_data.append([
                f["severity"].upper(),
                f["title"][:55],
                f["category"],
                f.get("cwe_id") or "-",
                f["status"],
            ])
        tbl = Table(table_data, colWidths=[65, 220, 85, 65, 70])
        tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ])
        )
        story.append(tbl)
        if untested_jobs:
            story.append(Spacer(1, 14))
            story.append(Paragraph("<b>Untested / Unavailable Scanners & Limitations</b>", styles["Heading2"]))
            for j in untested_jobs:
                story.append(Paragraph(f"- {j['scanner_name']} ({j['status']}): {html.escape(j.get('error_message') or '')}", styles["Normal"]))
        doc.build(story)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    return {
        "file_path": str(output_path),
        "file_size": output_path.stat().st_size,
        "sha256_hash": sha256_file(output_path),
    }
