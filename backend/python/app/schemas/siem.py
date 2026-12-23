from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLiteral = Literal["critical", "high", "medium", "low", "info"]
ThreatStatusLiteral = Literal["open", "acknowledged", "investigating", "false_positive", "resolved"]


class IngestEventRequest(BaseModel):
    source_tool: str = Field(min_length=2, max_length=64)
    event_type: str = Field(min_length=2, max_length=100)
    severity: SeverityLiteral = "info"
    message: str = Field(min_length=1, max_length=2000)
    source_ip: str | None = Field(default=None, max_length=64)
    actor: str | None = Field(default=None, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime | None = None


class BatchIngestRequest(BaseModel):
    events: list[IngestEventRequest] = Field(min_length=1, max_length=200)


class SecurityEventPublic(BaseModel):
    id: str
    source_tool: str
    event_type: str
    severity: str
    message: str
    source_ip: str | None = None
    actor: str | None = None
    payload: dict[str, Any]
    occurred_at: datetime


class DetectedThreatPublic(BaseModel):
    id: str
    source_event_id: str | None = None
    rule_id: str
    title: str
    severity: str
    status: str
    source_tool: str
    source_ip: str | None = None
    description: str
    indicators: dict[str, Any]
    created_at: datetime


class ThreatStatusUpdate(BaseModel):
    status: ThreatStatusLiteral


class SiemMetricsResponse(BaseModel):
    total_events: int
    open_alerts: int
    critical_alerts: int
    severity_counts: dict[str, int]
    source_counts: dict[str, int]
    timeline: list[dict[str, Any]]
