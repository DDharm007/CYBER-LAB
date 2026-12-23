from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import Settings, get_settings
from app.core.rbac import require_permission
from app.engines.target_policy import TargetPolicyError, validate_scan_target
from app.schemas.network import ValidateTargetRequest, ValidateTargetResponse
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/network-scanner", tags=["network-scanner"])


@router.post("/validate", response_model=ValidateTargetResponse)
def validate_target(
    payload: ValidateTargetRequest,
    _user: UserRecord = Depends(require_permission("tools:use")),
    settings: Settings = Depends(get_settings),
) -> ValidateTargetResponse:
    try:
        validated = validate_scan_target(
            payload.target,
            authorization_confirmed=payload.authorization_confirmed,
            allowed_cidrs=settings.allowed_cidr_list,
        )
    except TargetPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    return ValidateTargetResponse(
        target=validated.target,
        target_type=validated.target_type,
        allowed=True,
        expanded_host_count=validated.expanded_host_count,
        sample_hosts=validated.expanded_hosts[:8],
        reason=validated.reason,
    )
