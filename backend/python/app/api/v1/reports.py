import re
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.report_generator import collect_report_data, render_report
from app.models.platform import Report
from app.services.audit_service import AuditService, SqlAlchemyAuditStore
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/reports", tags=["reports"])

ReportFormat = Literal["json", "csv", "markdown", "pdf"]
ReportType = Literal["executive", "threats", "vulnerabilities", "incidents", "scans"]


class GenerateReportRequest(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    report_type: ReportType = "executive"
    format: ReportFormat = "pdf"
    severity_filter: Literal["critical", "high", "medium", "low", "info"] | None = None
    limit: int = Field(default=200, ge=1, le=500)


class ReportSummaryResponse(BaseModel):
    id: str
    title: str
    report_type: str
    format: str
    source_tool: str | None
    created_at: str
    summary: dict[str, Any]


def _safe_filename(title: str, ext: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", title.strip().lower()).strip("-")[:60]
    return f"{slug or 'cyberlab-report'}.{ext}"


def _serialize_report(report: Report) -> ReportSummaryResponse:
    return ReportSummaryResponse(
        id=str(report.id),
        title=report.title,
        report_type=report.report_type,
        format=report.format,
        source_tool=report.source_tool,
        created_at=report.created_at.isoformat(),
        summary=(report.payload or {}).get("summary", {}),
    )


@router.post("/generate", response_model=ReportSummaryResponse, status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: GenerateReportRequest,
    current_user: UserRecord = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> ReportSummaryResponse:
    snapshot = collect_report_data(
        db,
        report_type=payload.report_type,
        severity_filter=payload.severity_filter,
        limit=payload.limit,
    )
    report = Report(
        title=payload.title.strip(),
        report_type=payload.report_type,
        format=payload.format,
        source_tool="platform-reporting",
        generated_by_id=uuid.UUID(current_user.id),
        payload=snapshot,
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    AuditService(SqlAlchemyAuditStore(db)).record(
        action="report.generate",
        status="success",
        user_id=current_user.id,
        resource_type="report",
        resource_id=str(report.id),
        metadata={"report_type": report.report_type, "format": report.format},
    )
    return _serialize_report(report)


@router.get("", response_model=list[ReportSummaryResponse])
def list_reports(
    limit: int = Query(default=50, ge=1, le=200),
    _user: UserRecord = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> list[ReportSummaryResponse]:
    rows = db.scalars(select(Report).order_by(Report.created_at.desc()).limit(limit)).all()
    return [_serialize_report(r) for r in rows]


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    fmt: ReportFormat | None = Query(default=None, alias="format"),
    _user: UserRecord = Depends(require_permission("reports:read")),
    db: Session = Depends(get_db),
) -> Response:
    try:
        parsed_id = uuid.UUID(report_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "REPORT_NOT_FOUND", "message": "Report not found."},
        ) from exc

    report = db.get(Report, parsed_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "REPORT_NOT_FOUND", "message": "Report not found."},
        )

    export_fmt = fmt or report.format
    content, media_type, ext = render_report(
        title=report.title,
        fmt=export_fmt,
        data=report.payload or {},
    )
    filename = _safe_filename(report.title, ext)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
