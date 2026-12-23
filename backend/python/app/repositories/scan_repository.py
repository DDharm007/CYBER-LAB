import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.scans import ScanResult, ScanSession, ScanTarget


class ScanRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create_session(
        self,
        *,
        tool_name: str,
        created_by_id: uuid.UUID | None,
        authorization_confirmed: bool,
        config: dict[str, Any] | None = None,
        status: str = "pending",
    ) -> ScanSession:
        session = ScanSession(
            tool_name=tool_name,
            created_by_id=created_by_id,
            authorization_confirmed=authorization_confirmed,
            config=config or {},
            summary={},
            status=status,
            started_at=datetime.now(UTC) if status == "running" else None,
        )
        self.db.add(session)
        self.db.commit()
        self.db.refresh(session)
        return session

    def add_target(
        self,
        *,
        scan_session_id: uuid.UUID,
        target: str,
        target_type: str = "ip",
        expanded_host_count: int = 1,
    ) -> ScanTarget:
        record = ScanTarget(
            scan_session_id=scan_session_id,
            target=target,
            target_type=target_type,
            expanded_host_count=expanded_host_count,
        )
        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)
        return record

    def add_results(self, results: list[ScanResult]) -> None:
        self.db.add_all(results)
        self.db.commit()

    def get_session(self, session_id: uuid.UUID) -> ScanSession | None:
        return self.db.get(ScanSession, session_id)

    def list_recent(self, *, tool_name: str | None = None, limit: int = 20) -> list[ScanSession]:
        stmt = select(ScanSession)
        if tool_name:
            stmt = stmt.where(ScanSession.tool_name == tool_name)
        stmt = stmt.order_by(ScanSession.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())

    def count_all(self, *, tool_name: str | None = None) -> int:
        stmt = select(func.count(ScanSession.id))
        if tool_name:
            stmt = stmt.where(ScanSession.tool_name == tool_name)
        return int(self.db.scalar(stmt) or 0)
