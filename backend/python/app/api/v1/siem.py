import hashlib
import json
import uuid
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.v1.auth import get_audit_service
from app.api.v1.incidents import DEFAULT_CONTAINMENT, DEFAULT_REMEDIATION
from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.siem_correlation import CORRELATION_RULES, ingest_and_correlate
from app.models.siem import DetectedThreat, SecurityEvent
from app.repositories.incident_repository import IncidentRepository
from app.schemas.siem import (
    BatchIngestRequest,
    DetectedThreatPublic,
    IngestEventRequest,
    SecurityEventPublic,
    SiemMetricsResponse,
    ThreatStatusUpdate,
)
from app.services.audit_service import AuditService
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/siem", tags=["siem"])


def _to_public_event(ev: SecurityEvent) -> SecurityEventPublic:
    return SecurityEventPublic(
        id=str(ev.id),
        source_tool=ev.source_tool,
        event_type=ev.event_type,
        severity=ev.severity,
        message=ev.message,
        source_ip=ev.source_ip,
        actor=ev.actor,
        payload=ev.payload or {},
        occurred_at=ev.occurred_at,
    )


def _to_public_threat(t: DetectedThreat) -> DetectedThreatPublic:
    return DetectedThreatPublic(
        id=str(t.id),
        source_event_id=str(t.source_event_id) if t.source_event_id else None,
        rule_id=t.rule_id,
        title=t.title,
        severity=t.severity,
        status=t.status,
        source_tool=t.source_tool,
        source_ip=t.source_ip,
        description=t.description,
        indicators=t.indicators or {},
        created_at=t.created_at,
    )


@router.post("/events", response_model=SecurityEventPublic, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: IngestEventRequest,
    _user: UserRecord = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> SecurityEventPublic:
    ev, _alerts = ingest_and_correlate(
        db,
        source_tool=payload.source_tool,
        event_type=payload.event_type,
        severity=payload.severity,
        message=payload.message,
        source_ip=payload.source_ip,
        actor=payload.actor,
        payload=payload.payload,
        occurred_at=payload.occurred_at,
    )
    return _to_public_event(ev)


@router.post(
    "/events/batch",
    response_model=list[SecurityEventPublic],
    status_code=status.HTTP_201_CREATED,
)
def ingest_events_batch(
    payload: BatchIngestRequest,
    _user: UserRecord = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> list[SecurityEventPublic]:
    created = []
    for item in payload.events:
        ev, _ = ingest_and_correlate(
            db,
            source_tool=item.source_tool,
            event_type=item.event_type,
            severity=item.severity,
            message=item.message,
            source_ip=item.source_ip,
            actor=item.actor,
            payload=item.payload,
            occurred_at=item.occurred_at,
        )
        created.append(ev)
    return [_to_public_event(e) for e in created]


@router.get("/events", response_model=list[SecurityEventPublic])
def list_events(
    severity: str | None = Query(default=None),
    source_tool: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserRecord = Depends(require_permission("siem:read")),
    db: Session = Depends(get_db),
) -> list[SecurityEventPublic]:
    stmt = select(SecurityEvent)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if source_tool:
        stmt = stmt.where(SecurityEvent.source_tool == source_tool)
    if source_ip:
        stmt = stmt.where(SecurityEvent.source_ip == source_ip)
    if search and search.strip():
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.message.ilike(like),
                SecurityEvent.event_type.ilike(like),
                SecurityEvent.source_tool.ilike(like),
            )
        )
    stmt = stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)
    rows = db.scalars(stmt).all()
    return [_to_public_event(e) for e in rows]


@router.get("/alerts", response_model=list[DetectedThreatPublic])
def list_alerts(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserRecord = Depends(require_permission("siem:read")),
    db: Session = Depends(get_db),
) -> list[DetectedThreatPublic]:
    stmt = select(DetectedThreat)
    if status_filter:
        stmt = stmt.where(DetectedThreat.status == status_filter)
    if severity:
        stmt = stmt.where(DetectedThreat.severity == severity)
    stmt = stmt.order_by(DetectedThreat.created_at.desc()).limit(limit)
    return [_to_public_threat(t) for t in db.scalars(stmt).all()]


@router.patch("/alerts/{alert_id}", response_model=DetectedThreatPublic)
def update_alert_status(
    alert_id: str,
    payload: ThreatStatusUpdate,
    _user: UserRecord = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> DetectedThreatPublic:
    try:
        tid = uuid.UUID(alert_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ALERT_NOT_FOUND", "message": "Alert not found"},
        ) from exc

    threat = db.get(DetectedThreat, tid)
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ALERT_NOT_FOUND", "message": "Alert not found"},
        )
    threat.status = payload.status
    db.commit()
    db.refresh(threat)
    return _to_public_threat(threat)


@router.post("/alerts/{alert_id}/escalate", status_code=status.HTTP_201_CREATED)
def escalate_alert_to_incident(
    alert_id: str,
    user: UserRecord = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
    audit: AuditService = Depends(get_audit_service),
) -> dict[str, Any]:
    try:
        tid = uuid.UUID(alert_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ALERT_NOT_FOUND", "message": "Alert not found"},
        ) from exc

    threat = db.get(DetectedThreat, tid)
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ALERT_NOT_FOUND", "message": "Alert not found"},
        )

    inc_repo = IncidentRepository(db)
    incident = inc_repo.create_incident(
        title=f"[{threat.rule_id}] {threat.title}"[:255],
        description=threat.description,
        severity=threat.severity,
        category=threat.source_tool,
        owner_id=uuid.UUID(user.id),
    )
    incident.containment_checklist = [dict(x) for x in DEFAULT_CONTAINMENT]
    incident.remediation_checklist = [dict(x) for x in DEFAULT_REMEDIATION]
    incident.timeline = [
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "actor": user.username,
            "action": "escalated",
            "detail": f"Escalated from SIEM alert {threat.rule_id} ({threat.id})",
        }
    ]
    evidence_payload = json.dumps(
        {
            "alert_id": str(threat.id),
            "rule_id": threat.rule_id,
            "source_tool": threat.source_tool,
            "source_ip": threat.source_ip,
            "indicators": threat.indicators,
        },
        indent=2,
    )
    inc_repo.add_evidence(
        incident_id=incident.id,
        evidence_type="siem_alert",
        title=f"SIEM Alert {threat.rule_id}",
        content=evidence_payload,
        sha256_hash=hashlib.sha256(evidence_payload.encode("utf-8")).hexdigest(),
        added_by_id=uuid.UUID(user.id),
    )
    threat.status = "investigating"
    db.commit()

    audit.record(
        action="siem.alert_escalated",
        status="success",
        user_id=user.id,
        resource_type="incident",
        resource_id=str(incident.id),
        metadata={"alert_id": str(threat.id), "incident_key": incident.incident_key},
    )
    return {
        "incident_id": str(incident.id),
        "incident_key": incident.incident_key,
        "alert_id": str(threat.id),
        "alert_status": threat.status,
    }


@router.get("/rules")
def list_rules(
    _user: UserRecord = Depends(require_permission("siem:read")),
) -> list[dict[str, str]]:
    return CORRELATION_RULES


@router.get("/metrics", response_model=SiemMetricsResponse)
def get_metrics(
    _user: UserRecord = Depends(require_permission("siem:read")),
    db: Session = Depends(get_db),
) -> SiemMetricsResponse:
    total_events = int(db.scalar(select(func.count(SecurityEvent.id))) or 0)
    open_alerts = int(
        db.scalar(
            select(func.count(DetectedThreat.id)).where(
                DetectedThreat.status.in_(["open", "acknowledged", "investigating"])
            )
        )
        or 0
    )
    critical_alerts = int(
        db.scalar(
            select(func.count(DetectedThreat.id)).where(
                DetectedThreat.severity == "critical",
                DetectedThreat.status.in_(["open", "acknowledged", "investigating"]),
            )
        )
        or 0
    )

    sev_rows = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(
            SecurityEvent.severity
        )
    ).all()
    src_rows = db.execute(
        select(SecurityEvent.source_tool, func.count(SecurityEvent.id)).group_by(
            SecurityEvent.source_tool
        )
    ).all()

    recent_times = db.scalars(
        select(SecurityEvent.occurred_at).order_by(SecurityEvent.occurred_at.desc()).limit(500)
    ).all()
    buckets: Counter[str] = Counter()
    for ts in recent_times:
        buckets[ts.strftime("%Y-%m-%d %H:00Z")] += 1

    return SiemMetricsResponse(
        total_events=total_events,
        open_alerts=open_alerts,
        critical_alerts=critical_alerts,
        severity_counts={str(k): int(v) for k, v in sev_rows},
        source_counts={str(k): int(v) for k, v in src_rows},
        timeline=[{"bucket": k, "count": v} for k, v in sorted(buckets.items())],
    )
