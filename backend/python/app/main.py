import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import models as _models  # noqa: F401
from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.brute_force import router as brute_force_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.file_integrity import router as file_integrity_router
from app.api.v1.health import router as health_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.log_analyzer import router as log_analyzer_router
from app.api.v1.network_scanner import router as network_scanner_router
from app.api.v1.password_analyzer import router as password_analyzer_router
from app.api.v1.phishing_detector import router as phishing_detector_router
from app.api.v1.platform import router as platform_router
from app.api.v1.port_scanner import router as port_scanner_router
from app.api.v1.reports import router as reports_router
from app.api.v1.siem import router as siem_router
from app.api.v1.vulnerability_assessment import router as vuln_router
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.database.base import Base
from app.database.seed import seed_defaults
from app.database.session import get_engine, get_session_factory

logger = logging.getLogger("cyberlab.api")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    engine = get_engine()
    if settings.app_env != "production" and engine.dialect.name == "sqlite":
        Base.metadata.create_all(bind=engine)
        with get_session_factory()() as db:
            seed_defaults(db)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        description="Defensive cybersecurity intelligence and security analysis platform API.",
        docs_url="/api/docs" if settings.app_env != "production" else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    def _apply_security_headers(response: Response, request_id: str, path: str) -> None:
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if path.startswith("/api/v1/auth") or path.startswith("/api/v1/tools/password-analyzer"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"

    @app.middleware("http")
    async def request_context_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        start = time.perf_counter()
        path = request.url.path

        raw_content_length = request.headers.get("content-length")
        if raw_content_length is not None:
            try:
                content_length = int(raw_content_length)
                if content_length < 0:
                    raise ValueError("negative")
            except ValueError:
                err_resp = JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Invalid Content-Length header.",
                            "request_id": request_id,
                        }
                    },
                )
                _apply_security_headers(err_resp, request_id, path)
                return err_resp

            if content_length > settings.max_upload_bytes:
                err_resp = JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "PAYLOAD_TOO_LARGE",
                            "message": (
                                f"Request body exceeds maximum allowed size "
                                f"({settings.max_upload_bytes} bytes)."
                            ),
                            "request_id": request_id,
                        }
                    },
                )
                _apply_security_headers(err_resp, request_id, path)
                return err_resp

        response = await call_next(request)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        _apply_security_headers(response, request_id, path)

        logger.info(
            "http_request",
            extra={
                "request_id": request_id,
                "extra_data": {
                    "method": request.method,
                    "path": path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                },
            },
        )
        return response

    register_exception_handlers(app)
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(admin_router, prefix="/api/v1")
    app.include_router(dashboard_router, prefix="/api/v1")
    app.include_router(network_scanner_router, prefix="/api/v1")
    app.include_router(password_analyzer_router, prefix="/api/v1")
    app.include_router(phishing_detector_router, prefix="/api/v1")
    app.include_router(log_analyzer_router, prefix="/api/v1")
    app.include_router(file_integrity_router, prefix="/api/v1")
    app.include_router(siem_router, prefix="/api/v1")
    app.include_router(brute_force_router, prefix="/api/v1")
    app.include_router(vuln_router, prefix="/api/v1")
    app.include_router(port_scanner_router, prefix="/api/v1")
    app.include_router(incidents_router, prefix="/api/v1")
    app.include_router(platform_router, prefix="/api/v1")
    app.include_router(reports_router, prefix="/api/v1")
    return app


app = create_app()
