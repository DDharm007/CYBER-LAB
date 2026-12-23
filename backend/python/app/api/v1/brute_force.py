import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.brute_force import detect_brute_force
from app.engines.siem_correlation import ingest_and_correlate
from app.models.scans import ScanResult
from app.models.siem import DetectedThreat
from app.repositories.scan_repository import ScanRepository
from app.repositories.siem_repository import SiemRepository
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/brute-force", tags=["brute-force"])
TOOL_NAME = "brute-force"


class BruteForceAnalyzeRequest(BaseModel):
    raw_logs: str = Field(min_length=1, max_length=2_000_000)
    window_seconds: int = Field(default=300, ge=30, le=86400)
    ip_threshold: int = Field(default=5, ge=2, le=1000)
    spray_threshold: int = Field(default=4, ge=2, le=500)
    account_threshold: int = Field(default=5, ge=2, le=1000)
    ignore_ips: list[str] = Field(default_factory=list, max_length=50)
    label: str = Field(default="auth-log-analysis", max_length=120)


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
def analyze_auth_logs(
    payload: BruteForceAnalyzeRequest,
    user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = detect_brute_force(
        payload.raw_logs,
        window_seconds=payload.window_seconds,
        ip_threshold=payload.ip_threshold,
        spray_threshold=payload.spray_threshold,
        account_threshold=payload.account_threshold,
        ignore_ips=payload.ignore_ips,
    )

    repo = ScanRepository(db)
    session = repo.create_session(
        tool_name=TOOL_NAME,
        created_by_id=uuid.UUID(user.id),
        authorization_confirmed=True,
        config={
            "label": payload.label,
            "window_seconds": payload.window_seconds,
            "ip_threshold": payload.ip_threshold,
            "spray_threshold": payload.spray_threshold,
            "account_threshold": payload.account_threshold,
        },
        status="completed",
    )
    session.started_at = datetime.now(UTC)
    session.completed_at = datetime.now(UTC)
    session.summary = {
        "label": payload.label,
        "total_failures": result["total_failures"],
        "detection_count": result["detection_count"],
        "unique_source_ips": result["unique_source_ips"],
    }
    db.commit()

    siem_repo = SiemRepository(db)
    enriched: list[dict[str, Any]] = []
    for det in result["detections"]:
        ev, _ = ingest_and_correlate(
            db,
            source_tool=TOOL_NAME,
            event_type=f"bruteforce.{det['pattern']}",
            severity=det["severity"],
            message=det["description"],
            source_ip=det["source_ip"],
            actor=det["target_account"],
            payload={"scan_session_id": str(session.id), "attempts": det["attempt_count"]},
        )
        threat = siem_repo.record_threat(
            rule_id=f"BF-{det['pattern'].upper()[:12]}",
            title=det["description"][:255],
            severity=det["severity"],
            source_tool=TOOL_NAME,
            source_event_id=ev.id,
            source_ip=det["source_ip"],
            description=det["description"],
            indicators={
                "pattern": det["pattern"],
                "attempt_count": det["attempt_count"],
                "target_account": det["target_account"],
            },
        )
        repo.add_results(
            [
                ScanResult(
                    scan_session_id=session.id,
                    host=det["source_ip"] or det["target_account"] or "multiple",
                    state=det["pattern"],
                    service="auth",
                    severity=det["severity"],
                    banner=det["description"][:500],
                    details={"threat_id": str(threat.id), **det},
                )
            ]
        )
        enriched.append({**det, "threat_id": str(threat.id), "status": threat.status})

    return {
        "id": str(session.id),
        "label": payload.label,
        **result,
        "detections": enriched,
    }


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
            "label": (s.summary or {}).get("label", "auth-analysis"),
            "total_failures": int((s.summary or {}).get("total_failures", 0)),
            "detection_count": int((s.summary or {}).get("detection_count", 0)),
            "unique_source_ips": int((s.summary or {}).get("unique_source_ips", 0)),
            "created_at": s.created_at.isoformat(),
        }
        for s in rows
    ]


@router.patch("/alerts/{threat_id}/false-positive")
def mark_false_positive(
    threat_id: str,
    _user: UserRecord = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    try:
        tid = uuid.UUID(threat_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "THREAT_NOT_FOUND", "message": "Alert not found"},
        ) from exc
    threat = db.get(DetectedThreat, tid)
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "THREAT_NOT_FOUND", "message": "Alert not found"},
        )
    threat.status = "false_positive"
    db.commit()
    return {"id": str(threat.id), "status": threat.status}
