import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.models.auth import AuditLog, Role, User, UserSession
from app.schemas.auth import RoleName


def _parse_uuid(value: str | uuid.UUID | None) -> uuid.UUID | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


class UserRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_role_by_name(self, name: str) -> Role | None:
        return self.db.scalar(select(Role).where(Role.name == name))

    def ensure_role(self, name: str, description: str, permissions: list[str]) -> Role:
        role = self.get_role_by_name(name)
        if role is None:
            role = Role(name=name, description=description, permissions=permissions)
            self.db.add(role)
            self.db.commit()
            self.db.refresh(role)
        return role

    def count_users(self) -> int:
        return int(self.db.scalar(select(func.count(User.id))) or 0)

    def count_active_admins(self) -> int:
        stmt = (
            select(func.count(User.id))
            .join(Role, User.role_id == Role.id)
            .where(Role.name == "admin", User.is_active.is_(True))
        )
        return int(self.db.scalar(stmt) or 0)

    def get_user_by_email(self, email: str) -> User | None:
        stmt = (
            select(User)
            .options(joinedload(User.role_rel))
            .where(func.lower(User.email) == email.lower())
        )
        return self.db.scalar(stmt)

    def get_user_by_username(self, username: str) -> User | None:
        stmt = (
            select(User)
            .options(joinedload(User.role_rel))
            .where(func.lower(User.username) == username.lower())
        )
        return self.db.scalar(stmt)

    def get_user_by_id(self, user_id: str | uuid.UUID) -> User | None:
        uid = _parse_uuid(user_id)
        if uid is None:
            return None
        stmt = select(User).options(joinedload(User.role_rel)).where(User.id == uid)
        return self.db.scalar(stmt)

    def list_users(self) -> list[User]:
        stmt = select(User).options(joinedload(User.role_rel)).order_by(User.created_at.desc())
        return list(self.db.scalars(stmt).all())

    def create_user(
        self,
        *,
        email: str,
        username: str,
        password_hash: str,
        role_name: RoleName,
    ) -> User:
        role = self.get_role_by_name(role_name)
        if role is None:
            raise ValueError(f"Role '{role_name}' is not seeded")
        user = User(
            email=email.lower(),
            username=username,
            password_hash=password_hash,
            role_id=role.id,
        )
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        # Ensure relationship is populated
        _ = user.role_rel
        return user

    def update_user_role(self, user_id: str | uuid.UUID, role_name: RoleName) -> User | None:
        user = self.get_user_by_id(user_id)
        role = self.get_role_by_name(role_name)
        if not user or not role:
            return None
        user.role_id = role.id
        self.db.commit()
        self.db.refresh(user)
        user.role_rel = role
        return user

    def create_session(
        self,
        *,
        user_id: uuid.UUID,
        refresh_jti: str,
        expires_at: datetime,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> UserSession:
        session = UserSession(
            user_id=user_id,
            refresh_jti=refresh_jti,
            ip_address=ip_address,
            user_agent=user_agent[:255] if user_agent else None,
            expires_at=expires_at,
        )
        self.db.add(session)
        self.db.commit()
        self.db.refresh(session)
        return session

    def get_session_by_jti(self, jti: str) -> UserSession | None:
        return self.db.scalar(select(UserSession).where(UserSession.refresh_jti == jti))

    def get_session_by_id(self, session_id: str | uuid.UUID) -> UserSession | None:
        sid = _parse_uuid(session_id)
        if sid is None:
            return None
        return self.db.scalar(select(UserSession).where(UserSession.id == sid))

    def list_sessions_for_user(self, user_id: uuid.UUID) -> list[UserSession]:
        stmt = (
            select(UserSession)
            .where(UserSession.user_id == user_id)
            .order_by(UserSession.created_at.desc())
        )
        return list(self.db.scalars(stmt).all())

    def revoke_session(self, session_id: str | uuid.UUID) -> UserSession | None:
        session = self.get_session_by_id(session_id)
        if session and session.revoked_at is None:
            session.revoked_at = datetime.now(UTC)
            self.db.commit()
            self.db.refresh(session)
        return session

    def rotate_session_jti(
        self, session_id: uuid.UUID, new_jti: str, expires_at: datetime
    ) -> UserSession | None:
        session = self.get_session_by_id(session_id)
        if not session or session.revoked_at is not None:
            return None
        session.refresh_jti = new_jti
        session.expires_at = expires_at
        self.db.commit()
        self.db.refresh(session)
        return session


class AuditRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def add(
        self,
        *,
        action: str,
        status: str,
        user_id: str | uuid.UUID | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            user_id=_parse_uuid(user_id),
            action=action,
            status=status,
            resource_type=resource_type,
            resource_id=resource_id,
            ip_address=ip_address,
            user_agent=user_agent[:255] if user_agent else None,
            details=details or {},
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry

    def list_entries(
        self,
        *,
        action: str | None = None,
        status: str | None = None,
        user_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLog]:
        stmt = select(AuditLog)
        if action:
            stmt = stmt.where(AuditLog.action == action)
        if status:
            stmt = stmt.where(AuditLog.status == status)
        uid = _parse_uuid(user_id)
        if uid is not None:
            stmt = stmt.where(AuditLog.user_id == uid)
        stmt = stmt.order_by(AuditLog.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())
