from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import Settings, get_settings
from app.core.rate_limit import enforce_auth_rate_limit
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    SessionPublic,
    UserPublic,
)
from app.services.audit_service import AuditService, InMemoryAuditStore
from app.services.auth_service import AuthService, InMemoryAuthStore, UserRecord, to_public_user

router = APIRouter(prefix="/auth", tags=["auth"])
_bearer_scheme = HTTPBearer(auto_error=False)
_default_auth_store = InMemoryAuthStore()
_default_audit_store = InMemoryAuditStore()


def get_auth_store() -> InMemoryAuthStore:
    return _default_auth_store


def get_audit_store() -> InMemoryAuditStore:
    return _default_audit_store


def get_audit_service(
    audit_store: InMemoryAuditStore = Depends(get_audit_store),
) -> AuditService:
    return AuditService(store=audit_store)


def get_auth_service(
    store: InMemoryAuthStore = Depends(get_auth_store),
    settings: Settings = Depends(get_settings),
) -> AuthService:
    return AuthService(store=store, settings=settings)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    service: AuthService = Depends(get_auth_service),
) -> UserRecord:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "AUTH_REQUIRED", "message": "Authentication required"},
            headers={"WWW-Authenticate": "Bearer"},
        )
    return service.get_user_from_access_token(credentials.credentials)


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    _rate: None = Depends(enforce_auth_rate_limit),
    service: AuthService = Depends(get_auth_service),
    audit: AuditService = Depends(get_audit_service),
) -> AuthResponse:
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    result = service.register(
        email=str(payload.email),
        username=payload.username,
        password=payload.password,
        ip_address=ip,
        user_agent=ua,
    )
    audit.record(
        action="auth.register",
        status="success",
        user_id=result.user.id,
        resource_type="user",
        resource_id=result.user.id,
        ip_address=ip,
        user_agent=ua,
        metadata={"role": result.user.role, "username": result.user.username},
    )
    return result


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    _rate: None = Depends(enforce_auth_rate_limit),
    service: AuthService = Depends(get_auth_service),
    audit: AuditService = Depends(get_audit_service),
) -> AuthResponse:
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    try:
        result = service.login(
            email=str(payload.email),
            password=payload.password,
            ip_address=ip,
            user_agent=ua,
        )
    except HTTPException:
        audit.record(
            action="auth.login",
            status="failure",
            resource_type="auth",
            ip_address=ip,
            user_agent=ua,
            metadata={"email": str(payload.email).lower()},
        )
        raise
    audit.record(
        action="auth.login",
        status="success",
        user_id=result.user.id,
        resource_type="user",
        resource_id=result.user.id,
        ip_address=ip,
        user_agent=ua,
    )
    return result


@router.post("/refresh", response_model=AuthResponse)
def refresh(
    payload: RefreshRequest,
    service: AuthService = Depends(get_auth_service),
) -> AuthResponse:
    return service.refresh(payload.refresh_token)


@router.post("/logout")
def logout(
    payload: LogoutRequest,
    request: Request,
    service: AuthService = Depends(get_auth_service),
    audit: AuditService = Depends(get_audit_service),
) -> dict[str, str]:
    service.logout(payload.refresh_token)
    audit.record(
        action="auth.logout",
        status="success",
        resource_type="session",
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return {"status": "signed_out"}


@router.get("/me", response_model=UserPublic)
def me(current_user: UserRecord = Depends(get_current_user)) -> UserPublic:
    return to_public_user(current_user)


@router.get("/sessions", response_model=list[SessionPublic])
def list_sessions(
    current_user: UserRecord = Depends(get_current_user),
    store: InMemoryAuthStore = Depends(get_auth_store),
) -> list[SessionPublic]:
    sessions = store.list_sessions_for_user(current_user.id)
    return [
        SessionPublic(
            id=s.id,
            ip_address=s.ip_address,
            user_agent=s.user_agent,
            created_at=s.created_at,
            expires_at=s.expires_at,
            revoked_at=s.revoked_at,
            is_active=s.revoked_at is None,
        )
        for s in sessions
    ]


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    request: Request,
    current_user: UserRecord = Depends(get_current_user),
    store: InMemoryAuthStore = Depends(get_auth_store),
    audit: AuditService = Depends(get_audit_service),
) -> dict[str, str]:
    session = store.get_session_by_id(session_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "SESSION_NOT_FOUND", "message": "Session not found"},
        )
    if session.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Cannot revoke another user's session"},
        )
    store.revoke_session(session_id)
    audit.record(
        action="session.revoked",
        status="success",
        user_id=current_user.id,
        resource_type="session",
        resource_id=session_id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return {"status": "revoked", "session_id": session_id}
