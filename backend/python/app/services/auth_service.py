import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    create_token,
    decode_token,
    hash_password,
    validate_password_policy,
    verify_password,
)
from app.models.auth import User, UserSession
from app.repositories.user_repository import UserRepository
from app.schemas.auth import AuthResponse, RoleName, TokenPair, UserPublic

DEFAULT_ROLE_PERMISSIONS: dict[RoleName, list[str]] = {
    "admin": [
        "dashboard:read",
        "scans:read",
        "scans:execute",
        "tools:use",
        "siem:read",
        "siem:write",
        "incidents:read",
        "incidents:write",
        "reports:read",
        "reports:export",
        "audit:read",
        "users:manage",
        "settings:write",
    ],
    "analyst": [
        "dashboard:read",
        "scans:read",
        "scans:execute",
        "tools:use",
        "siem:read",
        "siem:write",
        "incidents:read",
        "incidents:write",
        "reports:read",
        "reports:export",
    ],
    "viewer": [
        "dashboard:read",
        "scans:read",
        "siem:read",
        "incidents:read",
        "reports:read",
    ],
}


@dataclass
class UserRecord:
    id: str
    email: str
    username: str
    password_hash: str
    role: RoleName
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class SessionRecord:
    id: str
    user_id: str
    refresh_jti: str
    ip_address: str | None
    user_agent: str | None
    expires_at: datetime
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    revoked_at: datetime | None = None


def _map_user(user: User) -> UserRecord:
    return UserRecord(
        id=str(user.id),
        email=user.email,
        username=user.username,
        password_hash=user.password_hash,
        role=user.role_rel.name,  # type: ignore[arg-type]
        is_active=user.is_active,
        created_at=user.created_at,
    )


def _map_session(session: UserSession) -> SessionRecord:
    return SessionRecord(
        id=str(session.id),
        user_id=str(session.user_id),
        refresh_jti=session.refresh_jti,
        ip_address=session.ip_address,
        user_agent=session.user_agent,
        expires_at=session.expires_at,
        created_at=session.created_at,
        revoked_at=session.revoked_at,
    )


def to_public_user(user: UserRecord) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        username=user.username,
        role=user.role,
        permissions=DEFAULT_ROLE_PERMISSIONS.get(user.role, []),
        is_active=user.is_active,
        created_at=user.created_at,
    )


class SqlAlchemyAuthStore:
    """Persistent AuthStore backed by PostgreSQL/SQLite via SQLAlchemy UserRepository."""

    def __init__(self, db: Session) -> None:
        self.repo = UserRepository(db)

    def count_users(self) -> int:
        return self.repo.count_users()

    def count_active_admins(self) -> int:
        return self.repo.count_active_admins()

    def get_user_by_email(self, email: str) -> UserRecord | None:
        user = self.repo.get_user_by_email(email)
        return _map_user(user) if user else None

    def get_user_by_username(self, username: str) -> UserRecord | None:
        user = self.repo.get_user_by_username(username)
        return _map_user(user) if user else None

    def get_user_by_id(self, user_id: str) -> UserRecord | None:
        user = self.repo.get_user_by_id(user_id)
        return _map_user(user) if user else None

    def list_users(self) -> list[UserRecord]:
        return [_map_user(u) for u in self.repo.list_users()]

    def create_user(
        self,
        *,
        email: str,
        username: str,
        password_hash: str,
        role: RoleName,
    ) -> UserRecord:
        user = self.repo.create_user(
            email=email,
            username=username,
            password_hash=password_hash,
            role_name=role,
        )
        return _map_user(user)

    def update_user_role(self, user_id: str, role: RoleName) -> UserRecord | None:
        user = self.repo.update_user_role(user_id, role)
        return _map_user(user) if user else None

    def create_session(
        self,
        *,
        user_id: str,
        refresh_jti: str,
        expires_at: datetime,
        ip_address: str | None,
        user_agent: str | None,
    ) -> SessionRecord:
        session = self.repo.create_session(
            user_id=uuid.UUID(user_id),
            refresh_jti=refresh_jti,
            expires_at=expires_at,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return _map_session(session)

    def get_session_by_jti(self, jti: str) -> SessionRecord | None:
        session = self.repo.get_session_by_jti(jti)
        return _map_session(session) if session else None

    def get_session_by_id(self, session_id: str) -> SessionRecord | None:
        session = self.repo.get_session_by_id(session_id)
        return _map_session(session) if session else None

    def list_sessions_for_user(self, user_id: str) -> list[SessionRecord]:
        return [_map_session(s) for s in self.repo.list_sessions_for_user(uuid.UUID(user_id))]

    def revoke_session(self, session_id: str) -> SessionRecord | None:
        session = self.repo.revoke_session(session_id)
        return _map_session(session) if session else None

    def rotate_session_jti(
        self, session_id: str, new_jti: str, expires_at: datetime
    ) -> SessionRecord | None:
        session = self.repo.rotate_session_jti(uuid.UUID(session_id), new_jti, expires_at)
        return _map_session(session) if session else None


class AuthService:
    def __init__(self, store: SqlAlchemyAuthStore, settings: Settings) -> None:
        self.store = store
        self.settings = settings

    def register(
        self,
        *,
        email: str,
        username: str,
        password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> AuthResponse:
        policy_err = validate_password_policy(password)
        if policy_err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "WEAK_PASSWORD", "message": policy_err},
            )

        normalized_email = email.strip().lower()
        normalized_username = username.strip()

        if self.store.get_user_by_email(normalized_email):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "EMAIL_EXISTS", "message": "Email is already registered"},
            )
        if self.store.get_user_by_username(normalized_username):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "USERNAME_EXISTS", "message": "Username is already taken"},
            )

        assigned_role: RoleName = "admin" if self.store.count_users() == 0 else "analyst"
        user = self.store.create_user(
            email=normalized_email,
            username=normalized_username,
            password_hash=hash_password(password),
            role=assigned_role,
        )
        tokens = self._issue_tokens_and_session(
            user=user,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return AuthResponse(user=to_public_user(user), tokens=tokens)

    def login(
        self,
        *,
        email: str,
        password: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> AuthResponse:
        user = self.store.get_user_by_email(email.strip().lower())
        if not user or not verify_password(user.password_hash, password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "INVALID_CREDENTIALS", "message": "Invalid credentials"},
            )
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "ACCOUNT_DISABLED", "message": "Account is disabled"},
            )
        tokens = self._issue_tokens_and_session(
            user=user,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return AuthResponse(user=to_public_user(user), tokens=tokens)

    def refresh(self, refresh_token: str) -> AuthResponse:
        try:
            payload = decode_token(refresh_token, self.settings, expected_type="refresh")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "INVALID_REFRESH_TOKEN", "message": "Invalid or expired token"},
            ) from exc

        jti = str(payload["jti"])
        session = self.store.get_session_by_jti(jti)
        if not session or session.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "SESSION_REVOKED", "message": "Session is no longer active"},
            )

        user = self.store.get_user_by_id(str(payload["sub"]))
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "INVALID_SESSION", "message": "User account unavailable"},
            )

        access_token, _, _ = create_token(
            subject=user.id,
            role=user.role,
            token_type="access",
            settings=self.settings,
        )
        new_refresh, new_jti, new_exp = create_token(
            subject=user.id,
            role=user.role,
            token_type="refresh",
            settings=self.settings,
        )
        self.store.rotate_session_jti(session.id, new_jti, new_exp)

        return AuthResponse(
            user=to_public_user(user),
            tokens=TokenPair(
                access_token=access_token,
                refresh_token=new_refresh,
                expires_in=self.settings.access_token_expire_minutes * 60,
            ),
        )

    def logout(self, refresh_token: str | None) -> None:
        if not refresh_token:
            return
        try:
            payload = decode_token(refresh_token, self.settings, expected_type="refresh")
        except Exception:
            return
        session = self.store.get_session_by_jti(str(payload["jti"]))
        if session:
            self.store.revoke_session(session.id)

    def get_user_from_access_token(self, token: str) -> UserRecord:
        try:
            payload = decode_token(token, self.settings, expected_type="access")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "INVALID_TOKEN", "message": "Invalid or expired access token"},
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        user = self.store.get_user_by_id(str(payload["sub"]))
        if not user or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "USER_NOT_FOUND", "message": "Authenticated user unavailable"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user

    def _issue_tokens_and_session(
        self,
        *,
        user: UserRecord,
        ip_address: str | None,
        user_agent: str | None,
    ) -> TokenPair:
        access_token, _, _ = create_token(
            subject=user.id,
            role=user.role,
            token_type="access",
            settings=self.settings,
        )
        refresh_token, refresh_jti, refresh_exp = create_token(
            subject=user.id,
            role=user.role,
            token_type="refresh",
            settings=self.settings,
        )
        self.store.create_session(
            user_id=user.id,
            refresh_jti=refresh_jti,
            expires_at=refresh_exp,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=self.settings.access_token_expire_minutes * 60,
        )
