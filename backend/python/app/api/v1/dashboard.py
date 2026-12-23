from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.v1.health import probe_rust_engine
from app.core.config import Settings, get_settings
from app.core.rbac import require_permission
from app.database.session import check_db_connection, get_db
from app.schemas.dashboard import (
    DashboardAnalyticsResponse,
    DashboardOverviewResponse,
    DashboardToolStatusResponse,
)
from app.services.auth_service import UserRecord
from app.services.dashboard_service import DashboardService

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview", response_model=DashboardOverviewResponse)
def get_dashboard_overview(
    _user: UserRecord = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
) -> DashboardOverviewResponse:
    return DashboardService(db).get_overview()


@router.get("/analytics", response_model=DashboardAnalyticsResponse)
def get_dashboard_analytics(
    _user: UserRecord = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
) -> DashboardAnalyticsResponse:
    return DashboardService(db).get_analytics()


@router.get("/tool-status", response_model=DashboardToolStatusResponse)
async def get_dashboard_tool_status(
    _user: UserRecord = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DashboardToolStatusResponse:
    db_info = check_db_connection()
    rust_info = await probe_rust_engine(settings)
    items = DashboardService(db).get_tool_status_items(str(rust_info["status"]))
    return DashboardToolStatusResponse(
        database_status=str(db_info["status"]),
        rust_engine_status=str(rust_info["status"]),
        tools=items,
    )
