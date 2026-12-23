"""Pure-Python security report generator backed by live database records.

Supports JSON, CSV, Markdown, and standards-compliant PDF 1.4 binary output
using built-in Helvetica Type1 font streams (no external native deps).
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.incidents import Incident
from app.models.integrity import IntegrityRecord
from app.models.scans import ScanResult, ScanSession
from app.models.siem import DetectedThreat, SecurityEvent
from app.models.vulnerability import VulnerabilityFinding
from app.services.severity import normalize_severity, severity_rank

VALID_FORMATS = ("json", "csv", "markdown", "pdf")
VALID_REPORT_TYPES = ("executive", "threats", "vulnerabilities", "incidents", "scans")


def collect_report_data(
    db: Session,
    *,
    report_type: str = "executive",
    severity_filter: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Query live database records and assemble a structured report snapshot."""
    sev_norm = normalize_severity(severity_filter) if severity_filter else None

    total_scans = db.scalar(select(func.count(ScanSession.id))) or 0
    total_events = db.scalar(select(func.count(SecurityEvent.id))) or 0
    total_threats = db.scalar(select(func.count(DetectedThreat.id))) or 0
    total_vulns = db.scalar(select(func.count(VulnerabilityFinding.id))) or 0
    total_incidents = db.scalar(select(func.count(Incident.id))) or 0
    integrity_drift_count = (
        db.scalar(
            select(func.count(IntegrityRecord.id)).where(
                IntegrityRecord.change_status.in_(["modified", "new", "deleted"])
            )
        )
        or 0
    )

    findings: list[dict[str, Any]] = []
    severity_counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    tool_counts: dict[str, int] = {}

    if report_type in ("executive", "threats"):
        for threat in db.scalars(
            select(DetectedThreat).order_by(DetectedThreat.created_at.desc()).limit(limit)
        ).all():
            sev = normalize_severity(threat.severity)
            if sev_norm and sev != sev_norm:
                continue
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            tool_counts[threat.source_tool] = tool_counts.get(threat.source_tool, 0) + 1
            findings.append(
                {
                    "kind": "threat",
                    "id": str(threat.id),
                    "source_tool": threat.source_tool,
                    "title": f"{threat.rule_id}: {threat.title}",
                    "severity": sev,
                    "status": threat.status,
                    "target": threat.source_ip or "siem",
                    "timestamp": threat.created_at.isoformat(),
                }
            )

    if report_type in ("executive", "vulnerabilities"):
        for vuln in db.scalars(
            select(VulnerabilityFinding)
            .order_by(VulnerabilityFinding.created_at.desc())
            .limit(limit)
        ).all():
            sev = normalize_severity(vuln.severity)
            if sev_norm and sev != sev_norm:
                continue
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            tool = "vulnerability-assessment"
            tool_counts[tool] = tool_counts.get(tool, 0) + 1
            findings.append(
                {
                    "kind": "vulnerability",
                    "id": str(vuln.id),
                    "source_tool": tool,
                    "title": f"{vuln.cve_id or 'Advisory'}: {vuln.title}",
                    "severity": sev,
                    "status": vuln.status,
                    "target": f"{vuln.asset}/{vuln.component}",
                    "timestamp": vuln.created_at.isoformat(),
                }
            )

    if report_type in ("executive", "scans"):
        scan_stmt = (
            select(ScanResult)
            .where(ScanResult.severity.in_(["low", "medium", "high", "critical"]))
            .order_by(ScanResult.created_at.desc())
            .limit(limit)
        )
        for sr in db.scalars(scan_stmt).all():
            sev = normalize_severity(sr.severity)
            if sev_norm and sev != sev_norm:
                continue
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            tool = sr.service or "scanner"
            tool_counts[tool] = tool_counts.get(tool, 0) + 1
            findings.append(
                {
                    "kind": "scan_finding",
                    "id": str(sr.id),
                    "source_tool": tool,
                    "title": f"{sr.state} - {sr.banner or sr.host}",
                    "severity": sev,
                    "status": sr.state,
                    "target": f"{sr.host}:{sr.port}" if sr.port else sr.host,
                    "timestamp": sr.created_at.isoformat(),
                }
            )

    incidents: list[dict[str, Any]] = []
    if report_type in ("executive", "incidents"):
        for inc in db.scalars(
            select(Incident).order_by(Incident.created_at.desc()).limit(limit)
        ).all():
            sev = normalize_severity(inc.severity)
            if sev_norm and sev != sev_norm:
                continue
            incidents.append(
                {
                    "incident_key": inc.incident_key,
                    "title": inc.title,
                    "severity": sev,
                    "status": inc.status,
                    "category": inc.category,
                    "created_at": inc.created_at.isoformat(),
                }
            )

    drift_records: list[dict[str, Any]] = []
    if report_type == "executive":
        for rec in db.scalars(
            select(IntegrityRecord)
            .where(IntegrityRecord.change_status.in_(["modified", "new", "deleted"]))
            .order_by(IntegrityRecord.checked_at.desc())
            .limit(50)
        ).all():
            drift_records.append(
                {
                    "baseline_name": rec.baseline_name,
                    "file_path": rec.file_path,
                    "change_status": rec.change_status,
                    "sha256_hash": rec.sha256_hash,
                    "checked_at": rec.checked_at.isoformat(),
                }
            )

    findings.sort(key=lambda item: (severity_rank(item["severity"]), item["timestamp"]))

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "report_type": report_type,
        "severity_filter": sev_norm,
        "summary": {
            "total_scans": total_scans,
            "total_security_events": total_events,
            "total_detected_threats": total_threats,
            "total_vulnerabilities": total_vulns,
            "total_incidents": total_incidents,
            "integrity_drift_records": integrity_drift_count,
            "included_findings": len(findings),
            "included_incidents": len(incidents),
        },
        "severity_breakdown": severity_counts,
        "tool_breakdown": tool_counts,
        "findings": findings,
        "incidents": incidents,
        "integrity_drift": drift_records,
    }


def render_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, indent=2, sort_keys=False).encode("utf-8")


def render_csv(data: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["kind", "id", "severity", "status", "source_tool", "target", "title", "time"])
    for item in data.get("findings", []):
        writer.writerow(
            [
                item.get("kind", ""),
                item.get("id", ""),
                item.get("severity", ""),
                item.get("status", ""),
                item.get("source_tool", ""),
                item.get("target", ""),
                item.get("title", ""),
                item.get("timestamp", ""),
            ]
        )
    for inc in data.get("incidents", []):
        writer.writerow(
            [
                "incident",
                inc.get("incident_key", ""),
                inc.get("severity", ""),
                inc.get("status", ""),
                "incident-response",
                inc.get("category", ""),
                inc.get("title", ""),
                inc.get("created_at", ""),
            ]
        )
    return buf.getvalue().encode("utf-8")


def render_markdown(title: str, data: dict[str, Any]) -> bytes:
    summary = data["summary"]
    sev = data["severity_breakdown"]
    lines = [
        f"# {title}",
        "",
        f"- **Generated At**: `{data['generated_at']}`",
        f"- **Report Type**: `{data['report_type']}`",
        f"- **Severity Filter**: `{data['severity_filter'] or 'all'}`",
        "",
        "## Platform Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total Scans | {summary['total_scans']} |",
        f"| Security Events | {summary['total_security_events']} |",
        f"| Detected Threats | {summary['total_detected_threats']} |",
        f"| Vulnerability Findings | {summary['total_vulnerabilities']} |",
        f"| Incidents | {summary['total_incidents']} |",
        f"| Integrity Drift Records | {summary['integrity_drift_records']} |",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for level in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {level.upper()} | {sev.get(level, 0)} |")

    lines.extend(["", "## Findings", ""])
    findings = data.get("findings", [])
    if not findings:
        lines.append("_No matching findings recorded._")
    else:
        lines.append("| Severity | Kind | Source Tool | Target | Title | Status |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for item in findings:
            safe_title = str(item["title"]).replace("|", "\\|")
            lines.append(
                f"| {item['severity'].upper()} | {item['kind']} | {item['source_tool']} "
                f"| {item['target']} | {safe_title} | {item['status']} |"
            )

    lines.extend(["", "## Incidents", ""])
    incidents = data.get("incidents", [])
    if not incidents:
        lines.append("_No matching incidents recorded._")
    else:
        lines.append("| Key | Severity | Status | Category | Title |")
        lines.append("| --- | --- | --- | --- | --- |")
        for inc in incidents:
            safe_title = str(inc["title"]).replace("|", "\\|")
            lines.append(
                f"| {inc['incident_key']} | {inc['severity'].upper()} | {inc['status']} "
                f"| {inc['category']} | {safe_title} |"
            )

    return ("\n".join(lines) + "\n").encode("utf-8")


def _pdf_escape(text: str) -> str:
    # Restrict to printable ASCII for standard Type1 Helvetica without custom encoding.
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(line: str, width: int = 92) -> list[str]:
    if len(line) <= width:
        return [line]
    chunks: list[str] = []
    current = line
    while len(current) > width:
        split_at = current.rfind(" ", 0, width)
        if split_at <= 20:
            split_at = width
        chunks.append(current[:split_at].rstrip())
        current = current[split_at:].lstrip()
    if current:
        chunks.append(current)
    return chunks


def render_pdf(title: str, data: dict[str, Any]) -> bytes:
    """Render a minimal, valid PDF 1.4 binary with xref table and multi-page text."""
    summary = data["summary"]
    sev = data["severity_breakdown"]

    raw_lines: list[tuple[str, int, bool]] = [
        ("CYBER//LAB SECURITY REPORT", 15, True),
        (title, 12, True),
        (f"Generated: {data['generated_at']}", 9, False),
        (
            f"Type: {data['report_type']}  |  Severity Filter: {data['severity_filter'] or 'all'}",
            9,
            False,
        ),
        ("-" * 92, 8, False),
        ("PLATFORM SUMMARY", 11, True),
        (
            f"Scans: {summary['total_scans']}   Events: {summary['total_security_events']}   "
            f"Threats: {summary['total_detected_threats']}   "
            f"Vulnerabilities: {summary['total_vulnerabilities']}",
            9,
            False,
        ),
        (
            f"Incidents: {summary['total_incidents']}   "
            f"Integrity Drift: {summary['integrity_drift_records']}   "
            f"Included Findings: {summary['included_findings']}",
            9,
            False,
        ),
        (
            f"Severity -> CRITICAL: {sev.get('critical', 0)}  HIGH: {sev.get('high', 0)}  "
            f"MEDIUM: {sev.get('medium', 0)}  LOW: {sev.get('low', 0)}  INFO: {sev.get('info', 0)}",
            9,
            False,
        ),
        ("", 8, False),
        ("FINDINGS", 11, True),
    ]

    findings = data.get("findings", [])
    if not findings:
        raw_lines.append(("No matching findings recorded.", 9, False))
    else:
        for item in findings[:120]:
            entry = (
                f"[{item['severity'].upper()}] {item['source_tool']} | "
                f"{item['target']} | {item['title']} ({item['status']})"
            )
            for part in _wrap_line(entry, 92):
                raw_lines.append((part, 8, False))

    raw_lines.append(("", 8, False))
    raw_lines.append(("INCIDENTS", 11, True))
    incidents = data.get("incidents", [])
    if not incidents:
        raw_lines.append(("No matching incidents recorded.", 9, False))
    else:
        for inc in incidents[:60]:
            entry = (
                f"[{inc['severity'].upper()}] {inc['incident_key']} | "
                f"{inc['status']} | {inc['title']}"
            )
            for part in _wrap_line(entry, 92):
                raw_lines.append((part, 8, False))

    # Paginate on US Letter (612 x 792 pt), top margin 752, bottom margin 48.
    pages: list[list[tuple[str, int, bool, float]]] = []
    current_page: list[tuple[str, int, bool, float]] = []
    y = 748.0
    for text, font_size, bold in raw_lines:
        step = font_size + 5.0
        if y - step < 48.0:
            pages.append(current_page)
            current_page = []
            y = 748.0
        current_page.append((text, font_size, bold, y))
        y -= step
    if current_page or not pages:
        pages.append(current_page)

    # PDF objects:
    # 1: Catalog, 2: Pages, 3: Font F1 (Helvetica), 4: Font F2 (Helvetica-Bold)
    # Then per page: Page object + Content stream object
    objects: list[bytes] = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_ids: list[int] = []
    first_page_obj = 5
    for idx in range(len(pages)):
        page_obj_ids.append(first_page_obj + idx * 2)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(pages)} >>\nendobj\n".encode(
            "ascii"
        )
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )
    objects.append(
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
    )

    for idx, page_lines in enumerate(pages):
        page_id = first_page_obj + idx * 2
        content_id = page_id + 1
        stream_cmds = ["BT"]
        for text, font_size, bold, line_y in page_lines:
            if not text:
                continue
            font_name = "/F2" if bold else "/F1"
            escaped = _pdf_escape(text)
            stream_cmds.append(
                f"{font_name} {font_size} Tf 1 0 0 1 48 {line_y:.1f} Tm ({escaped}) Tj"
            )
        stream_cmds.append(
            f"/F1 8 Tf 1 0 0 1 48 28 Tm (CYBER//LAB - Page {idx + 1} of {len(pages)}) Tj"
        )
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

        objects.append(
            (
                f"{page_id} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_id} 0 R >>\nendobj\n"
            ).encode("ascii")
        )
        objects.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def render_report(
    *,
    title: str,
    fmt: str,
    data: dict[str, Any],
) -> tuple[bytes, str, str]:
    """Return (content_bytes, media_type, file_extension)."""
    if fmt == "json":
        return render_json(data), "application/json", "json"
    if fmt == "csv":
        return render_csv(data), "text/csv; charset=utf-8", "csv"
    if fmt == "markdown":
        return render_markdown(title, data), "text/markdown; charset=utf-8", "md"
    if fmt == "pdf":
        return render_pdf(title, data), "application/pdf", "pdf"
    raise ValueError(f"Unsupported report format: {fmt}")
