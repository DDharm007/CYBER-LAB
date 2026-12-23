import csv
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.python_port_scanner import PortScanJob, job_manager
from app.engines.target_policy import TargetPolicyError, parse_ports, validate_scan_target
from app.models.scans import ScanResult, ScanSession
from app.repositories.scan_repository import ScanRepository
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/port-scanner", tags=["port-scanner"])
TOOL_NAME = "port-scanner"


class PortScanJobRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    ports: str = Field(default="22,80,443,5432,8000,8080", min_length=1, max_length=512)
    concurrency: int = Field(default=50, ge=1, le=100)
    timeout_ms: int = Field(default=500, ge=100, le=3000)
    rate_delay_ms: int = Field(default=0, ge=0, le=500)
    grab_banner: bool = True
    authorization_confirmed: bool = False


def _persist_job(db: Session, user_id: str, job: PortScanJob) -> ScanSession:
    repo = ScanRepository(db)
    sid = uuid.UUID(job.id)
    session = db.get(ScanSession, sid)
    if session is None:
        session = ScanSession(
            id=sid,
            tool_name=TOOL_NAME,
            created_by_id=uuid.UUID(user_id),
            authorization_confirmed=True,
            config={
                "host": job.target,
                "concurrency": job.concurrency,
                "timeout_ms": job.timeout_ms,
                "rate_delay_ms": job.rate_delay_ms,
                "grab_banner": job.grab_banner,
            },
            status=job.status,
            started_at=job.created_at,
            completed_at=datetime.now(UTC),
        )
        db.add(session)
        db.commit()
    session.status = job.status
    session.completed_at = datetime.now(UTC)
    session.summary = job.to_dict(include_results=False)
    db.commit()

    repo.add_target(scan_session_id=sid, target=job.target, target_type="ip")
    repo.add_results(
        [
            ScanResult(
                scan_session_id=sid,
                host=r["host"],
                port=r["port"],
                protocol=r["protocol"],
                state=r["state"],
                service=r["service"],
                banner=r["banner"],
                severity=r["severity"],
                details={"latency_ms": r["latency_ms"]},
            )
            for r in job.results
        ]
    )
    return session


@router.post("/jobs", status_code=status.HTTP_201_CREATED)
async def create_and_run_job(
    payload: PortScanJobRequest,
    user: UserRecord = Depends(require_permission("scans:execute")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        validated = validate_scan_target(
            payload.host,
            authorization_confirmed=payload.authorization_confirmed,
            allowed_cidrs=settings.allowed_cidr_list,
            max_hosts=1,
        )
        ports = parse_ports(payload.ports, max_ports=2048)
    except TargetPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    job = job_manager.create_job(
        target=validated.expanded_hosts[0],
        ports=ports,
        timeout_ms=payload.timeout_ms,
        concurrency=payload.concurrency,
        rate_delay_ms=payload.rate_delay_ms,
        grab_banner=payload.grab_banner,
    )
    await job_manager.execute_job(job)
    _persist_job(db, user.id, job)
    return job.to_dict(include_results=True)


@router.get("/jobs")
def list_jobs(
    limit: int = Query(default=25, ge=1, le=100),
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = ScanRepository(db).list_recent(tool_name=TOOL_NAME, limit=limit)
    return [
        {
            "id": str(s.id),
            "status": s.status,
            "target": (s.summary or {}).get("target", ""),
            "open_count": int((s.summary or {}).get("open_count", 0)),
            "total_ports": int((s.summary or {}).get("total_ports", 0)),
            "duration_ms": float((s.summary or {}).get("duration_ms", 0.0)),
            "created_at": s.created_at.isoformat(),
        }
        for s in rows
    ]


def _load_job_from_db(db: Session, job_id: str) -> tuple[ScanSession, list[ScanResult]]:
    try:
        sid = uuid.UUID(job_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "JOB_NOT_FOUND", "message": "Scan job not found"},
        ) from exc
    session = db.get(ScanSession, sid)
    if not session or session.tool_name != TOOL_NAME:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "JOB_NOT_FOUND", "message": "Scan job not found"},
        )
    results = list(
        db.scalars(
            select(ScanResult)
            .where(ScanResult.scan_session_id == sid)
            .order_by(ScanResult.port)
        ).all()
    )
    return session, results


@router.get("/jobs/{job_id}")
def get_job(
    job_id: str,
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    live = job_manager.get_job(job_id)
    if live is not None:
        return live.to_dict(include_results=True)
    session, results = _load_job_from_db(db, job_id)
    return {
        **(session.summary or {}),
        "id": str(session.id),
        "status": session.status,
        "results": [
            {
                "host": r.host,
                "port": r.port,
                "protocol": r.protocol or "tcp",
                "state": r.state,
                "service": r.service,
                "banner": r.banner,
                "latency_ms": (r.details or {}).get("latency_ms"),
                "severity": r.severity,
            }
            for r in results
        ],
    }


@router.post("/jobs/{job_id}/cancel")
def cancel_job(
    job_id: str,
    _user: UserRecord = Depends(require_permission("scans:execute")),
) -> dict[str, str]:
    job = job_manager.cancel_job(job_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "JOB_NOT_FOUND", "message": "Active job not found"},
        )
    return {"id": job.id, "status": job.status}


@router.get("/jobs/{job_id}/export")
def export_job(
    job_id: str,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    _user: UserRecord = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    session, results = _load_job_from_db(db, job_id)
    if format == "json":
        payload = {
            "job_id": str(session.id),
            "summary": session.summary,
            "results": [
                {
                    "host": r.host,
                    "port": r.port,
                    "state": r.state,
                    "service": r.service,
                    "banner": r.banner,
                    "latency_ms": (r.details or {}).get("latency_ms"),
                }
                for r in results
            ],
        }
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="port-scan-{job_id}.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["host", "port", "protocol", "state", "service", "banner", "latency_ms"])
    for r in results:
        writer.writerow(
            [
                r.host,
                r.port,
                r.protocol,
                r.state,
                r.service or "",
                r.banner or "",
                (r.details or {}).get("latency_ms", ""),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="port-scan-{job_id}.csv"'},
    )
