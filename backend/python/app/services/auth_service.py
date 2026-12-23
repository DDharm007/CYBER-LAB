import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from fastapi import HTTPException, status

from app.core.config import Settings
from app.core.security import (
    create_token,
    decode_token,
    hash_password,
    validate_password_policy,
    verify_password,
)
from app.schemas.auth import AuthResponse, RoleName, TokenPair, UserPublic

# Baseline permission mapping; expanded in RBAC module (Commit 07).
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


class AuthStore(Protocol):
    def count_users(self) -> int: ...
    def get_user_by_email(self, email: str) -> UserRecord | None: ...
    def get_user_by_username(self, username: str) -> UserRecord | None: ...
    def get_user_by_id(self, user_id: str) -> UserRecord | None: ...
    def list_users(self) -> list[UserRecord]: ...
    def create_user(self, record: UserRecord) -> UserRecord: ...
    def update_user_role(self, user_id: str, role: RoleName) -> UserRecord | None: ...
    def create_session(self, record: SessionRecord) -> SessionRecord: ...
    def get_session_by_jti(self, jti: str) -> SessionRecord | None: ...
    def get_session_by_id(self, session_id: str) -> SessionRecord | None: ...
    def list_sessions_for_user(self, user_id: str) -> list[SessionRecord]: ...
    def revoke_session(self, session_id: str) -> SessionRecord | None: ...
    def rotate_session_jti(
        self, session_id: str, new_jti: str, expires_at: datetime
    ) -> SessionRecord | None: ...


class InMemoryAuthStore:
    """Temporary pre-DB AuthStore replaced by SQLAlchemy repositories in Milestone 04."""

    def __init__(self) -> None:
        self._users: dict[str, UserRecord] = {}
        self._sessions: dict[str, SessionRecord] = {}

    def count_users(self) -> int:
        return len(self._users)

    def get_user_by_email(self, email: str) -> UserRecord | None:
        lowered = email.lower()
        return next((u for u in self._users.values() if u.email.lower() == lowered), None)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        lowered = username.lower()
        return next((u for u in self._users.values() if u.username.lower() == lowered), None)

    def get_user_by_id(self, user_id: str) -> UserRecord | None:
        return self._users.get(user_id)

    def list_users(self) -> list[UserRecord]:
        return list(self._users.values())

    def create_user(self, record: UserRecord) -> UserRecord:
        self._users[record.id] = record
        return record

    def update_user_role(self, user_id: str, role: RoleName) -> UserRecord | None:
        user = self._users.get(user_id)
        if not user:
            return None
        user.role = role
        return user

    def create_session(self, record: SessionRecord) -> SessionRecord:
        self._sessions[record.id] = record
        return record

    def get_session_by_jti(self, jti: str) -> SessionRecord | None:
        return next((s for s in self._sessions.values() if s.refresh_jti == jti), None)

    def get_session_by_id(self, session_id: str) -> SessionRecord | None:
        return self._sessions.get(session_id)

    def list_sessions_for_user(self, user_id: str) -> list[SessionRecord]:
        return [s for s in self._sessions.values() if s.user_id == user_id]

    def revoke_session(self, session_id: str) -> SessionRecord | None:
        session = self._sessions.get(session_id)
        if session and session.revoked_at is None:
            session.revoked_at = datetime.now(UTC)
        return session

    def rotate_session_jti(
        self, session_id: str, new_jti: str, expires_at: datetime
    ) -> SessionRecord | None:
        session = self._sessions.get(session_id)
        if not session or session.revoked_at is not None:
            return None
        session.refresh_jti = new_jti
        session.expires_at = expires_at
        return session

    def reset(self) -> None:
        self._users.clear()
        self._sessions.clear()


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


class AuthService:
    def __init__(self, store: AuthStore, settings: Settings) -> None:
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
        user = UserRecord(
            id=str(uuid.uuid4()),
            email=normalized_email,
            username=normalized_username,
            password_hash=hash_password(password),
            role=assigned_role,
        )
        self.store.create_user(user)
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
            SessionRecord(
                id=str(uuid.uuid4()),
                user_id=user.id,
                refresh_jti=refresh_jti,
                ip_address=ip_address,
                user_agent=user_agent[:255] if user_agent else None,
                expires_at=refresh_exp,
            )
        )
        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=self.settings.access_token_expire_minutes * 60,
        )
