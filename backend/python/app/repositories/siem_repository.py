import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.siem import DetectedThreat, SecurityEvent


class SiemRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def record_event(
        self,
        *,
        source_tool: str,
        event_type: str,
        severity: str,
        message: str,
        source_ip: str | None = None,
        actor: str | None = None,
        payload: dict[str, Any] | None = None,
        occurred_at: datetime | None = None,
    ) -> SecurityEvent:
        event = SecurityEvent(
            source_tool=source_tool,
            event_type=event_type,
            severity=severity,
            message=message,
            source_ip=source_ip,
            actor=actor,
            payload=payload or {},
            occurred_at=occurred_at or datetime.now(UTC),
        )
        self.db.add(event)
        self.db.commit()
        self.db.refresh(event)
        return event

    def record_threat(
        self,
        *,
        rule_id: str,
        title: str,
        severity: str,
        source_tool: str,
        description: str = "",
        source_event_id: uuid.UUID | None = None,
        source_ip: str | None = None,
        indicators: dict[str, Any] | None = None,
    ) -> DetectedThreat:
        threat = DetectedThreat(
            source_event_id=source_event_id,
            rule_id=rule_id,
            title=title,
            severity=severity,
            source_tool=source_tool,
            source_ip=source_ip,
            description=description,
            indicators=indicators or {},
        )
        self.db.add(threat)
        self.db.commit()
        self.db.refresh(threat)
        return threat

    def list_events(self, *, severity: str | None = None, limit: int = 50) -> list[SecurityEvent]:
        stmt = select(SecurityEvent)
        if severity:
            stmt = stmt.where(SecurityEvent.severity == severity)
        stmt = stmt.order_by(SecurityEvent.occurred_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())

    def severity_counts(self) -> dict[str, int]:
        rows = self.db.execute(
            select(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(
                SecurityEvent.severity
            )
        ).all()
        return {str(sev): int(count) for sev, count in rows}
