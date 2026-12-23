from collections import Counter

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.database.session import get_db
from app.models.siem import DetectedThreat, SecurityEvent
from app.repositories.siem_repository import SiemRepository
from app.schemas.siem import (
    BatchIngestRequest,
    IngestEventRequest,
    SecurityEventPublic,
    SiemMetricsResponse,
)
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


@router.post("/events", response_model=SecurityEventPublic, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: IngestEventRequest,
    _user: UserRecord = Depends(require_permission("siem:write")),
    db: Session = Depends(get_db),
) -> SecurityEventPublic:
    ev = SiemRepository(db).record_event(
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
    repo = SiemRepository(db)
    created = [
        repo.record_event(
            source_tool=item.source_tool,
            event_type=item.event_type,
            severity=item.severity,
            message=item.message,
            source_ip=item.source_ip,
            actor=item.actor,
            payload=item.payload,
            occurred_at=item.occurred_at,
        )
        for item in payload.events
    ]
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
