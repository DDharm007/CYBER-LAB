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
    UserPublic,
)
from app.services.auth_service import AuthService, InMemoryAuthStore, UserRecord, to_public_user

router = APIRouter(prefix="/auth", tags=["auth"])
_bearer_scheme = HTTPBearer(auto_error=False)
_default_auth_store = InMemoryAuthStore()


def get_auth_store() -> InMemoryAuthStore:
    return _default_auth_store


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
) -> AuthResponse:
    return service.register(
        email=str(payload.email),
        username=payload.username,
        password=payload.password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    _rate: None = Depends(enforce_auth_rate_limit),
    service: AuthService = Depends(get_auth_service),
) -> AuthResponse:
    return service.login(
        email=str(payload.email),
        password=payload.password,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/refresh", response_model=AuthResponse)
def refresh(
    payload: RefreshRequest,
    service: AuthService = Depends(get_auth_service),
) -> AuthResponse:
    return service.refresh(payload.refresh_token)


@router.post("/logout")
def logout(
    payload: LogoutRequest,
    service: AuthService = Depends(get_auth_service),
) -> dict[str, str]:
    service.logout(payload.refresh_token)
    return {"status": "signed_out"}


@router.get("/me", response_model=UserPublic)
def me(current_user: UserRecord = Depends(get_current_user)) -> UserPublic:
    return to_public_user(current_user)
