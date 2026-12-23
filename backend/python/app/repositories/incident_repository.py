import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.incidents import Incident, IncidentEvidence


class IncidentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def next_incident_key(self) -> str:
        year = datetime.now(UTC).year
        count = int(self.db.scalar(select(func.count(Incident.id))) or 0)
        return f"INC-{year}-{count + 1:04d}"

    def create_incident(
        self,
        *,
        title: str,
        description: str = "",
        severity: str = "medium",
        category: str = "general",
        owner_id: uuid.UUID | None = None,
    ) -> Incident:
        incident = Incident(
            incident_key=self.next_incident_key(),
            title=title,
            description=description,
            severity=severity,
            category=category,
            owner_id=owner_id,
            containment_checklist=[],
            remediation_checklist=[],
            timeline=[],
        )
        self.db.add(incident)
        self.db.commit()
        self.db.refresh(incident)
        return incident

    def add_evidence(
        self,
        *,
        incident_id: uuid.UUID,
        evidence_type: str,
        title: str,
        content: str = "",
        sha256_hash: str | None = None,
        metadata: dict[str, Any] | None = None,
        added_by_id: uuid.UUID | None = None,
    ) -> IncidentEvidence:
        item = IncidentEvidence(
            incident_id=incident_id,
            evidence_type=evidence_type,
            title=title,
            content=content,
            sha256_hash=sha256_hash,
            metadata_json=metadata or {},
            added_by_id=added_by_id,
        )
        self.db.add(item)
        self.db.commit()
        self.db.refresh(item)
        return item

    def get_by_id(self, incident_id: uuid.UUID) -> Incident | None:
        return self.db.get(Incident, incident_id)

    def list_incidents(self, *, status: str | None = None, limit: int = 50) -> list[Incident]:
        stmt = select(Incident)
        if status:
            stmt = stmt.where(Incident.status == status)
        stmt = stmt.order_by(Incident.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())
