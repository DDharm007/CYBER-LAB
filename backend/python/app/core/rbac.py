from collections.abc import Callable

from fastapi import Depends, HTTPException, status

from app.api.v1.auth import get_current_user
from app.schemas.auth import RoleName
from app.services.auth_service import DEFAULT_ROLE_PERMISSIONS, UserRecord


def get_permissions_for_role(role: RoleName) -> list[str]:
    return DEFAULT_ROLE_PERMISSIONS.get(role, [])


def require_roles(*allowed_roles: RoleName) -> Callable[[UserRecord], UserRecord]:
    def dependency(current_user: UserRecord = Depends(get_current_user)) -> UserRecord:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "FORBIDDEN",
                    "message": "Insufficient role privileges for this operation",
                },
            )
        return current_user

    return dependency


def require_permission(permission: str) -> Callable[[UserRecord], UserRecord]:
    def dependency(current_user: UserRecord = Depends(get_current_user)) -> UserRecord:
        perms = get_permissions_for_role(current_user.role)
        if permission not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "FORBIDDEN",
                    "message": f"Missing required permission: {permission}",
                },
            )
        return current_user

    return dependency
