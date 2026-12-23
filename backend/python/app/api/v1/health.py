import platform
from datetime import UTC, datetime
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Response, status

from app.core.config import Settings, get_settings
from app.database.session import check_db_connection

router = APIRouter(tags=["health"])


async def probe_rust_engine(settings: Settings) -> dict[str, Any]:
    url = f"{settings.rust_engine_url.rstrip('/')}/health"
    try:
        async with httpx.AsyncClient(timeout=0.75) as client:
            response = await client.get(url)
            if response.status_code == 200:
                payload = response.json()
                return {
                    "status": "online",
                    "url": settings.rust_engine_url,
                    "version": payload.get("version"),
                }
            return {
                "status": "degraded",
                "url": settings.rust_engine_url,
                "http_status": response.status_code,
            }
    except Exception:
        return {
            "status": "unreachable",
            "url": settings.rust_engine_url,
        }


@router.get("/health")
async def health_check(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    db_status = check_db_connection()
    rust_status = await probe_rust_engine(settings)
    overall = (
        "healthy"
        if db_status["status"] == "online" and rust_status["status"] == "online"
        else "degraded"
    )
    return {
        "status": overall,
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "python_version": platform.python_version(),
        "timestamp": datetime.now(UTC).isoformat(),
        "dependencies": {
            "database": db_status,
            "rust_engine": rust_status,
        },
    }


@router.get("/ready")
async def readiness_check(
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    db_status = check_db_connection()
    if db_status["status"] != "online":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {
        "status": "ready" if db_status["status"] == "online" else "not_ready",
        "service": settings.app_name,
        "version": settings.app_version,
        "database": db_status,
        "timestamp": datetime.now(UTC).isoformat(),
    }
