import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.logging import redact_value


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


class InMemoryAuditStore:
    """Temporary pre-DB audit store replaced by SQLAlchemy repositories in Milestone 04."""

    def __init__(self) -> None:
        self._entries: list[AuditLogRecord] = []

    def add(self, entry: AuditLogRecord) -> AuditLogRecord:
        self._entries.append(entry)
        return entry

    def list_entries(
        self,
        *,
        action: str | None = None,
        status: str | None = None,
        user_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogRecord]:
        results = self._entries
        if action:
            results = [e for e in results if e.action == action]
        if status:
            results = [e for e in results if e.status == status]
        if user_id:
            results = [e for e in results if e.user_id == user_id]
        return list(reversed(results))[:limit]

    def reset(self) -> None:
        self._entries.clear()


class AuditService:
    def __init__(self, store: InMemoryAuditStore) -> None:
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
        entry = AuditLogRecord(
            id=str(uuid.uuid4()),
            action=action,
            status=status,
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            user_agent=user_agent[:255] if user_agent else None,
            metadata=sanitize_metadata(metadata),
        )
        return self.store.add(entry)
