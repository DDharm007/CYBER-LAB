from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel

from app.api.v1.auth import get_audit_service, get_auth_store
from app.core.rbac import require_roles
from app.schemas.auth import RoleName, UserPublic
from app.services.audit_service import AuditService
from app.services.auth_service import InMemoryAuthStore, UserRecord, to_public_user

router = APIRouter(prefix="/admin", tags=["admin"])


class UpdateRoleRequest(BaseModel):
    role: RoleName


class AuditLogPublic(BaseModel):
    id: str
    action: str
    status: str
    user_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    ip_address: str | None = None
    metadata: dict[str, Any]
    created_at: datetime


@router.get("/users", response_model=list[UserPublic])
def list_users(
    _admin: UserRecord = Depends(require_roles("admin")),
    store: InMemoryAuthStore = Depends(get_auth_store),
) -> list[UserPublic]:
    return [to_public_user(u) for u in store.list_users()]


@router.patch("/users/{user_id}/role", response_model=UserPublic)
def update_user_role(
    user_id: str,
    payload: UpdateRoleRequest,
    request: Request,
    admin: UserRecord = Depends(require_roles("admin")),
    store: InMemoryAuthStore = Depends(get_auth_store),
    audit: AuditService = Depends(get_audit_service),
) -> UserPublic:
    target = store.get_user_by_id(user_id)
    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "USER_NOT_FOUND", "message": "User not found"},
        )

    if target.role == "admin" and payload.role != "admin":
        admin_count = sum(1 for u in store.list_users() if u.role == "admin" and u.is_active)
        if admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "LAST_ADMIN",
                    "message": "Cannot demote the last active administrator",
                },
            )

    previous_role = target.role
    updated = store.update_user_role(user_id, payload.role)
    assert updated is not None

    audit.record(
        action="user.role_updated",
        status="success",
        user_id=admin.id,
        resource_type="user",
        resource_id=updated.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        metadata={"previous_role": previous_role, "new_role": payload.role},
    )
    return to_public_user(updated)


@router.get("/audit-logs", response_model=list[AuditLogPublic])
def list_audit_logs(
    action: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    user_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _admin: UserRecord = Depends(require_roles("admin")),
    audit: AuditService = Depends(get_audit_service),
) -> list[AuditLogPublic]:
    entries = audit.store.list_entries(
        action=action,
        status=status_filter,
        user_id=user_id,
        limit=limit,
    )
    return [
        AuditLogPublic(
            id=e.id,
            action=e.action,
            status=e.status,
            user_id=e.user_id,
            resource_type=e.resource_type,
            resource_id=e.resource_id,
            ip_address=e.ip_address,
            metadata=e.metadata,
            created_at=e.created_at,
        )
        for e in entries
    ]
