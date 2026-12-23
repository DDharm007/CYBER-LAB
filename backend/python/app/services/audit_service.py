from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import redact_value
from app.models.auth import AuditLog
from app.repositories.user_repository import AuditRepository


@dataclass
class AuditLogRecord:
    id: str
    action: str
    status: str
    user_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    return {str(k): redact_value(str(k), v) for k, v in metadata.items()}


def _map_audit(entry: AuditLog) -> AuditLogRecord:
    return AuditLogRecord(
        id=str(entry.id),
        action=entry.action,
        status=entry.status,
        user_id=str(entry.user_id) if entry.user_id else None,
        resource_type=entry.resource_type,
        resource_id=entry.resource_id,
        ip_address=entry.ip_address,
        user_agent=entry.user_agent,
        metadata=entry.details or {},
        created_at=entry.created_at,
    )


class SqlAlchemyAuditStore:
    def __init__(self, db: Session) -> None:
        self.repo = AuditRepository(db)

    def add(
        self,
        *,
        action: str,
        status: str,
        user_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLogRecord:
        entry = self.repo.add(
            action=action,
            status=status,
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            user_agent=user_agent,
            details=metadata or {},
        )
        return _map_audit(entry)

    def list_entries(
        self,
        *,
        action: str | None = None,
        status: str | None = None,
        user_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogRecord]:
        return [
            _map_audit(e)
            for e in self.repo.list_entries(
                action=action,
                status=status,
                user_id=user_id,
                limit=limit,
            )
        ]


class AuditService:
    def __init__(self, store: SqlAlchemyAuditStore) -> None:
        self.store = store

    def record(
        self,
        *,
        action: str,
        status: str,
        user_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLogRecord:
        return self.store.add(
            action=action,
            status=status,
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata=sanitize_metadata(metadata),
        )
