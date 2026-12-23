import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.v1.auth import get_audit_service
from app.core.rbac import require_permission
from app.database.session import get_db
from app.models.incidents import Incident
from app.repositories.incident_repository import IncidentRepository
from app.schemas.incidents import (
    CreateIncidentRequest,
    EvidencePublic,
    IncidentDetailPublic,
    IncidentPublic,
    UpdateIncidentRequest,
)
from app.services.audit_service import AuditService
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/incidents", tags=["incidents"])

DEFAULT_CONTAINMENT = [
    {"id": "c1", "label": "Isolate affected host or disable compromised account", "done": False},
    {"id": "c2", "label": "Block malicious source IP(s) at firewall/WAF", "done": False},
    {"id": "c3", "label": "Preserve volatile logs and forensic evidence", "done": False},
]

DEFAULT_REMEDIATION = [
    {"id": "r1", "label": "Rotate affected credentials, tokens, and keys", "done": False},
    {"id": "r2", "label": "Patch vulnerable software or remove persistence", "done": False},
    {"id": "r3", "label": "Document root cause and lessons learned", "done": False},
]


def _timeline_entry(actor: str, action: str, detail: str) -> dict[str, str]:
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "actor": actor,
        "action": action,
        "detail": detail,
    }


def _to_public(inc: Incident) -> IncidentPublic:
    return IncidentPublic(
        id=str(inc.id),
        incident_key=inc.incident_key,
        title=inc.title,
        description=inc.description,
        severity=inc.severity,
        status=inc.status,
        category=inc.category,
        owner_id=str(inc.owner_id) if inc.owner_id else None,
        containment_checklist=inc.containment_checklist or [],
        remediation_checklist=inc.remediation_checklist or [],
        timeline=inc.timeline or [],
        resolved_at=inc.resolved_at,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
    )


def _to_detail(inc: Incident) -> IncidentDetailPublic:
    base = _to_public(inc)
    evidence_items = [
        EvidencePublic(
            id=str(ev.id),
            evidence_type=ev.evidence_type,
            title=ev.title,
            content=ev.content,
            sha256_hash=ev.sha256_hash,
            metadata=ev.metadata_json or {},
            created_at=ev.created_at,
        )
        for ev in (inc.evidence or [])
    ]
    return IncidentDetailPublic(**base.model_dump(), evidence=evidence_items)


def _get_incident_or_404(db: Session, incident_id: str) -> Incident:
    try:
        iid = uuid.UUID(incident_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "INCIDENT_NOT_FOUND", "message": "Incident not found"},
        ) from exc
    stmt = select(Incident).options(joinedload(Incident.evidence)).where(Incident.id == iid)
    inc = db.scalar(stmt)
    if not inc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "INCIDENT_NOT_FOUND", "message": "Incident not found"},
        )
    return inc


@router.post("", response_model=IncidentDetailPublic, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: CreateIncidentRequest,
    request: Request,
    user: UserRecord = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
    audit: AuditService = Depends(get_audit_service),
) -> IncidentDetailPublic:
    owner_uuid = uuid.UUID(payload.owner_id) if payload.owner_id else uuid.UUID(user.id)
    inc = IncidentRepository(db).create_incident(
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        category=payload.category,
        owner_id=owner_uuid,
    )
    inc.containment_checklist = [dict(x) for x in DEFAULT_CONTAINMENT]
    inc.remediation_checklist = [dict(x) for x in DEFAULT_REMEDIATION]
    inc.timeline = [
        _timeline_entry(user.username, "created", f"Incident {inc.incident_key} opened")
    ]
    db.commit()
    db.refresh(inc)

    audit.record(
        action="incident.created",
        status="success",
        user_id=user.id,
        resource_type="incident",
        resource_id=str(inc.id),
        ip_address=request.client.host if request.client else None,
        metadata={"incident_key": inc.incident_key, "severity": inc.severity},
    )
    return _to_detail(_get_incident_or_404(db, str(inc.id)))


@router.get("", response_model=list[IncidentPublic])
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserRecord = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> list[IncidentPublic]:
    stmt = select(Incident)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if category:
        stmt = stmt.where(Incident.category == category)
    stmt = stmt.order_by(Incident.created_at.desc()).limit(limit)
    return [_to_public(i) for i in db.scalars(stmt).all()]


@router.get("/{incident_id}", response_model=IncidentDetailPublic)
def get_incident(
    incident_id: str,
    _user: UserRecord = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentDetailPublic:
    return _to_detail(_get_incident_or_404(db, incident_id))


@router.patch("/{incident_id}", response_model=IncidentDetailPublic)
def update_incident(
    incident_id: str,
    payload: UpdateIncidentRequest,
    user: UserRecord = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
    audit: AuditService = Depends(get_audit_service),
) -> IncidentDetailPublic:
    inc = _get_incident_or_404(db, incident_id)
    timeline = list(inc.timeline or [])
    changes: list[str] = []

    if payload.title is not None:
        inc.title = payload.title
    if payload.description is not None:
        inc.description = payload.description
    if payload.category is not None:
        inc.category = payload.category
    if payload.severity is not None and payload.severity != inc.severity:
        changes.append(f"severity {inc.severity} -> {payload.severity}")
        inc.severity = payload.severity
    if payload.status is not None and payload.status != inc.status:
        changes.append(f"status {inc.status} -> {payload.status}")
        inc.status = payload.status
        if payload.status in {"remediated", "closed"} and inc.resolved_at is None:
            inc.resolved_at = datetime.now(UTC)
    if payload.owner_id is not None:
        inc.owner_id = uuid.UUID(payload.owner_id)
    if payload.containment_checklist is not None:
        inc.containment_checklist = [c.model_dump() for c in payload.containment_checklist]
        changes.append("containment checklist updated")
    if payload.remediation_checklist is not None:
        inc.remediation_checklist = [c.model_dump() for c in payload.remediation_checklist]
        changes.append("remediation checklist updated")

    if changes:
        timeline.append(_timeline_entry(user.username, "updated", "; ".join(changes)))
        inc.timeline = timeline

    db.commit()
    db.refresh(inc)

    audit.record(
        action="incident.updated",
        status="success",
        user_id=user.id,
        resource_type="incident",
        resource_id=str(inc.id),
        metadata={"changes": changes},
    )
    return _to_detail(_get_incident_or_404(db, str(inc.id)))
