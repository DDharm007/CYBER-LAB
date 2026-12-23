from datetime import datetime
from typing import Any

from pydantic import BaseModel


class DashboardMetrics(BaseModel):
    total_scans: int
    open_threats: int
    vulnerability_findings: int
    active_incidents: int
    total_events: int
    integrity_baselines: int


class RecentScanItem(BaseModel):
    id: str
    tool_name: str
    status: str
    authorization_confirmed: bool
    summary: dict[str, Any]
    created_at: datetime


class RecentEventItem(BaseModel):
    id: str
    source_tool: str
    event_type: str
    severity: str
    message: str
    source_ip: str | None = None
    occurred_at: datetime


class ActiveIncidentItem(BaseModel):
    id: str
    incident_key: str
    title: str
    severity: str
    status: str
    created_at: datetime


class DashboardOverviewResponse(BaseModel):
    metrics: DashboardMetrics
    recent_scans: list[RecentScanItem]
    recent_events: list[RecentEventItem]
    active_incidents: list[ActiveIncidentItem]


class SeverityBucket(BaseModel):
    severity: str
    count: int


class ToolVolumeBucket(BaseModel):
    tool_name: str
    count: int


class DashboardAnalyticsResponse(BaseModel):
    severity_breakdown: list[SeverityBucket]
    scan_volume_by_tool: list[ToolVolumeBucket]


class ToolStatusItem(BaseModel):
    tool_id: str
    display_name: str
    enabled: bool
    engine: str
    status: str


class DashboardToolStatusResponse(BaseModel):
    database_status: str
    rust_engine_status: str
    tools: list[ToolStatusItem]
