import csv
import io
import json
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.v1.auth import get_audit_service
from app.core.config import Settings, get_settings
from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.network_scanner import execute_network_scan
from app.engines.target_policy import TargetPolicyError, parse_ports, validate_scan_target
from app.models.scans import ScanResult, ScanSession
from app.repositories.scan_repository import ScanRepository
from app.schemas.network import (
    NetworkPortResult,
    NetworkScanRequest,
    NetworkScanResponse,
    NetworkScanSummary,
    ValidateTargetRequest,
    ValidateTargetResponse,
)
from app.services.audit_service import AuditService
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/network-scanner", tags=["network-scanner"])
TOOL_NAME = "network-scanner"


@router.post("/validate", response_model=ValidateTargetResponse)
def validate_target(
    payload: ValidateTargetRequest,
    _user: UserRecord = Depends(require_permission("tools:use")),
    settings: Settings = Depends(get_settings),
) -> ValidateTargetResponse:
    try:
        validated = validate_scan_target(
            payload.target,
            authorization_confirmed=payload.authorization_confirmed,
            allowed_cidrs=settings.allowed_cidr_list,
        )
    except TargetPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    return ValidateTargetResponse(
        target=validated.target,
        target_type=validated.target_type,
        allowed=True,
        expanded_host_count=validated.expanded_host_count,
        sample_hosts=validated.expanded_hosts[:8],
        reason=validated.reason,
    )


@router.post("/scan", response_model=NetworkScanResponse, status_code=status.HTTP_201_CREATED)
async def run_scan(
    payload: NetworkScanRequest,
    request: Request,
    user: UserRecord = Depends(require_permission("scans:execute")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    audit: AuditService = Depends(get_audit_service),
) -> NetworkScanResponse:
    try:
        validated = validate_scan_target(
            payload.target,
            authorization_confirmed=payload.authorization_confirmed,
            allowed_cidrs=settings.allowed_cidr_list,
        )
        ports = parse_ports(payload.ports)
    except TargetPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    engine_used, raw_results, duration_ms = await execute_network_scan(
        settings=settings,
        hosts=validated.expanded_hosts,
        ports=ports,
        timeout_ms=payload.timeout_ms,
        concurrency=payload.concurrency,
        authorization_confirmed=True,
    )

    open_count = sum(1 for r in raw_results if r["state"] == "open")
    closed_count = sum(1 for r in raw_results if r["state"] == "closed")
    filtered_count = sum(1 for r in raw_results if r["state"] == "filtered")

    repo = ScanRepository(db)
    session = repo.create_session(
        tool_name=TOOL_NAME,
        created_by_id=uuid.UUID(user.id),
        authorization_confirmed=True,
        config={
            "target": validated.target,
            "ports": payload.ports,
            "timeout_ms": payload.timeout_ms,
            "concurrency": payload.concurrency,
        },
        status="completed",
    )
    session.started_at = datetime.now(UTC)
    session.completed_at = datetime.now(UTC)
    session.summary = {
        "target": validated.target,
        "engine_used": engine_used,
        "host_count": validated.expanded_host_count,
        "open_count": open_count,
        "closed_count": closed_count,
        "filtered_count": filtered_count,
        "total_checked": len(raw_results),
        "duration_ms": duration_ms,
    }
    db.commit()

    repo.add_target(
        scan_session_id=session.id,
        target=validated.target,
        target_type=validated.target_type,
        expanded_host_count=validated.expanded_host_count,
    )
    repo.add_results(
        [
            ScanResult(
                scan_session_id=session.id,
                host=r["host"],
                port=r["port"],
                protocol=r["protocol"],
                state=r["state"],
                service=r["service"],
                banner=r["banner"],
                severity=r["severity"],
                details={"latency_ms": r["latency_ms"]},
            )
            for r in raw_results
        ]
    )

    audit.record(
        action="scan.network_completed",
        status="success",
        user_id=user.id,
        resource_type="scan_session",
        resource_id=str(session.id),
        ip_address=request.client.host if request.client else None,
        metadata={
            "target": validated.target,
            "open_count": open_count,
            "engine_used": engine_used,
        },
    )

    return NetworkScanResponse(
        id=str(session.id),
        target=validated.target,
        status=session.status,
        engine_used=engine_used,
        host_count=validated.expanded_host_count,
        open_count=open_count,
        closed_count=closed_count,
        filtered_count=filtered_count,
        duration_ms=duration_ms,
        results=[NetworkPortResult(**r) for r in raw_results],
        created_at=session.created_at,
    )


@router.get("/scans", response_model=list[NetworkScanSummary])
def list_scans(
    limit: int = Query(default=25, ge=1, le=100),
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> list[NetworkScanSummary]:
    rows = ScanRepository(db).list_recent(tool_name=TOOL_NAME, limit=limit)
    return [
        NetworkScanSummary(
            id=str(s.id),
            status=s.status,
            target=(s.summary or {}).get("target"),
            engine_used=(s.summary or {}).get("engine_used"),
            open_count=int((s.summary or {}).get("open_count", 0)),
            total_checked=int((s.summary or {}).get("total_checked", 0)),
            summary=s.summary or {},
            created_at=s.created_at,
        )
        for s in rows
    ]


def _load_scan_or_404(db: Session, scan_id: str) -> tuple[ScanSession, list[ScanResult]]:
    try:
        sid = uuid.UUID(scan_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SCAN_NOT_FOUND", "message": "Scan session not found"},
        ) from exc

    session = db.get(ScanSession, sid)
    if not session or session.tool_name != TOOL_NAME:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SCAN_NOT_FOUND", "message": "Scan session not found"},
        )
    results = list(
        db.scalars(
            select(ScanResult)
            .where(ScanResult.scan_session_id == sid)
            .order_by(ScanResult.host, ScanResult.port)
        ).all()
    )
    return session, results


@router.get("/scans/{scan_id}", response_model=NetworkScanResponse)
def get_scan(
    scan_id: str,
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> NetworkScanResponse:
    session, results = _load_scan_or_404(db, scan_id)
    summary = session.summary or {}
    return NetworkScanResponse(
        id=str(session.id),
        target=str(summary.get("target", "")),
        status=session.status,
        engine_used=str(summary.get("engine_used", "unknown")),
        host_count=int(summary.get("host_count", 0)),
        open_count=int(summary.get("open_count", 0)),
        closed_count=int(summary.get("closed_count", 0)),
        filtered_count=int(summary.get("filtered_count", 0)),
        duration_ms=float(summary.get("duration_ms", 0.0)),
        results=[
            NetworkPortResult(
                host=r.host,
                port=int(r.port or 0),
                protocol=r.protocol or "tcp",
                state=r.state,
                service=r.service,
                banner=r.banner,
                latency_ms=(r.details or {}).get("latency_ms"),
                severity=r.severity,
            )
            for r in results
        ],
        created_at=session.created_at,
    )


@router.get("/scans/{scan_id}/export")
def export_scan(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|csv)$"),
    _user: UserRecord = Depends(require_permission("reports:export")),
    db: Session = Depends(get_db),
) -> Response:
    session, results = _load_scan_or_404(db, scan_id)
    target = (session.summary or {}).get("target", "scan")
    if format == "json":
        payload = {
            "scan_id": str(session.id),
            "target": target,
            "summary": session.summary,
            "results": [
                {
                    "host": r.host,
                    "port": r.port,
                    "protocol": r.protocol,
                    "state": r.state,
                    "service": r.service,
                    "severity": r.severity,
                    "latency_ms": (r.details or {}).get("latency_ms"),
                }
                for r in results
            ],
        }
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="network-scan-{scan_id}.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["host", "port", "protocol", "state", "service", "severity", "latency_ms"])
    for r in results:
        writer.writerow(
            [
                r.host,
                r.port,
                r.protocol,
                r.state,
                r.service or "",
                r.severity,
                (r.details or {}).get("latency_ms", ""),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="network-scan-{scan_id}.csv"'},
    )
