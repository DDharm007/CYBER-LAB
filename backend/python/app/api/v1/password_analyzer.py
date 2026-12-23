from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.core.rbac import require_permission
from app.engines.password_analyzer import analyze_password, generate_secure_password
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/password-analyzer", tags=["password-analyzer"])


class PasswordAnalyzeRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class PasswordGenerateRequest(BaseModel):
    length: int = Field(default=20, ge=12, le=64)
    include_symbols: bool = True


@router.post("/analyze")
def analyze(
    payload: PasswordAnalyzeRequest,
    _user: UserRecord = Depends(require_permission("tools:use")),
) -> dict[str, Any]:
    # Strictly in-memory: never persisted, never logged, never echoed back.
    return analyze_password(payload.password)


@router.post("/generate")
def generate(
    payload: PasswordGenerateRequest,
    _user: UserRecord = Depends(require_permission("tools:use")),
) -> dict[str, Any]:
    candidate = generate_secure_password(
        length=payload.length,
        include_symbols=payload.include_symbols,
    )
    return {
        "password": candidate,
        "analysis": analyze_password(candidate),
    }
