import csv
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.log_analyzer import analyze_log_lines
from app.engines.siem_correlation import ingest_and_correlate
from app.models.scans import ScanResult, ScanSession
from app.repositories.scan_repository import ScanRepository
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/log-analyzer", tags=["log-analyzer"])
TOOL_NAME = "log-analyzer"


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
async def analyze_logs(
    file: UploadFile | None = File(default=None),
    raw_text: str | None = Form(default=None),
    label: str = Form(default="log-upload"),
    user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    lines: list[str] = []
    source_name = label[:120]

    if file is not None:
        source_name = (file.filename or label)[:120]
        total_bytes = 0
        remainder = b""
        while True:
            chunk = await file.read(65536)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > settings.max_upload_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail={
                        "code": "FILE_TOO_LARGE",
                        "message": (
                            f"Upload exceeds max limit of {settings.max_upload_bytes} bytes."
                        ),
                    },
                )
            data = remainder + chunk
            parts = data.split(b"\n")
            remainder = parts[-1]
            for raw_line in parts[:-1]:
                lines.append(raw_line.decode("utf-8", errors="replace"))
        if remainder:
            lines.append(remainder.decode("utf-8", errors="replace"))
    elif raw_text and raw_text.strip():
        encoded_size = len(raw_text.encode("utf-8"))
        if encoded_size > settings.max_upload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail={
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": "Log payload exceeds maximum allowed size.",
                },
            )
        lines = raw_text.splitlines()
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "EMPTY_LOG", "message": "Provide a log file or raw log text."},
        )

    analysis = analyze_log_lines(lines)

    repo = ScanRepository(db)
    session = repo.create_session(
        tool_name=TOOL_NAME,
        created_by_id=uuid.UUID(user.id),
        authorization_confirmed=True,
        config={"source_name": source_name},
        status="completed",
    )
    session.started_at = datetime.now(UTC)
    session.completed_at = datetime.now(UTC)
    session.summary = {
        "source_name": source_name,
        "detected_format": analysis["detected_format"],
        "total_lines": analysis["total_lines"],
        "parsed_lines": analysis["parsed_lines"],
        "failed_logins": analysis["failed_logins"],
        "suspicious_events": analysis["suspicious_events"],
        "unique_ips": analysis["unique_ips"],
        "severity_counts": analysis["severity_counts"],
        "rule_counts": analysis["rule_counts"],
        "top_ips": analysis["top_ips"],
        "timeline": analysis["timeline"],
    }
    db.commit()

    repo.add_results(
        [
            ScanResult(
                scan_session_id=session.id,
                host=f.get("source_ip") or source_name,
                state=f["rule_id"],
                service=analysis["detected_format"],
                severity=f["severity"],
                banner=f["message"][:500],
                details={
                    "line_number": f["line_number"],
                    "timestamp": f["timestamp"],
                    "description": f["description"],
                },
            )
            for f in analysis["findings"]
        ]
    )

    high_count = sum(1 for f in analysis["findings"] if f["severity"] in {"high", "critical"})
    if high_count > 0:
        ingest_and_correlate(
            db,
            source_tool=TOOL_NAME,
            event_type="logs.high_severity_findings",
            severity="high",
            message=f"{high_count} high-severity log finding(s) detected in {source_name}",
            payload={"scan_session_id": str(session.id), "high_count": high_count},
        )

    return {"id": str(session.id), "source_name": source_name, **analysis}


@router.get("/history")
def list_history(
    limit: int = Query(default=25, ge=1, le=100),
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = ScanRepository(db).list_recent(tool_name=TOOL_NAME, limit=limit)
    return [
        {
            "id": str(s.id),
            "source_name": (s.summary or {}).get("source_name", "log"),
            "detected_format": (s.summary or {}).get("detected_format", "generic"),
            "parsed_lines": int((s.summary or {}).get("parsed_lines", 0)),
            "suspicious_events": int((s.summary or {}).get("suspicious_events", 0)),
            "failed_logins": int((s.summary or {}).get("failed_logins", 0)),
            "created_at": s.created_at.isoformat(),
        }
        for s in rows
    ]


def _load_analysis_or_404(db: Session, analysis_id: str) -> tuple[ScanSession, list[ScanResult]]:
    try:
        sid = uuid.UUID(analysis_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ANALYSIS_NOT_FOUND", "message": "Log analysis not found"},
        ) from exc
    session = db.get(ScanSession, sid)
    if not session or session.tool_name != TOOL_NAME:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ANALYSIS_NOT_FOUND", "message": "Log analysis not found"},
        )
    findings = list(
        db.scalars(select(ScanResult).where(ScanResult.scan_session_id == sid)).all()
    )
    return session, findings


@router.get("/analyses/{analysis_id}")
def get_analysis(
    analysis_id: str,
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    session, findings = _load_analysis_or_404(db, analysis_id)
    return {
        "id": str(session.id),
        **(session.summary or {}),
        "findings": [
            {
                "line_number": (r.details or {}).get("line_number"),
                "timestamp": (r.details or {}).get("timestamp"),
                "rule_id": r.state,
                "severity": r.severity,
                "description": (r.details or {}).get("description", ""),
                "source_ip": r.host,
                "message": r.banner or "",
            }
            for r in findings
        ],
    }


@router.get("/analyses/{analysis_id}/export")
def export_analysis(
    analysis_id: str,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    _user: UserRecord = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    session, findings = _load_analysis_or_404(db, analysis_id)
    if format == "json":
        payload = {
            "id": str(session.id),
            "summary": session.summary,
            "findings": [
                {
                    "line_number": (r.details or {}).get("line_number"),
                    "timestamp": (r.details or {}).get("timestamp"),
                    "rule_id": r.state,
                    "severity": r.severity,
                    "source_ip": r.host,
                    "message": r.banner,
                }
                for r in findings
            ],
        }
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="log-analysis-{analysis_id}.json"'
            },
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["line_number", "timestamp", "rule_id", "severity", "source_ip", "message"])
    for r in findings:
        writer.writerow(
            [
                (r.details or {}).get("line_number", ""),
                (r.details or {}).get("timestamp", ""),
                r.state,
                r.severity,
                r.host,
                r.banner or "",
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="log-analysis-{analysis_id}.csv"'},
    )
