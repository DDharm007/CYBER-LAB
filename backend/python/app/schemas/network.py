from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ValidateTargetRequest(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    authorization_confirmed: bool = False


class ValidateTargetResponse(BaseModel):
    target: str
    target_type: str
    allowed: bool
    expanded_host_count: int
    sample_hosts: list[str]
    reason: str


class NetworkScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    ports: str = Field(default="22,80,443,8080", min_length=1, max_length=512)
    timeout_ms: int = Field(default=500, ge=100, le=3000)
    concurrency: int = Field(default=32, ge=1, le=64)
    authorization_confirmed: bool = False


class NetworkPortResult(BaseModel):
    host: str
    port: int
    protocol: str = "tcp"
    state: str
    service: str | None = None
    banner: str | None = None
    latency_ms: float | None = None
    severity: str = "info"


class NetworkScanResponse(BaseModel):
    id: str
    target: str
    status: str
    engine_used: str
    host_count: int
    open_count: int
    closed_count: int
    filtered_count: int
    duration_ms: float
    results: list[NetworkPortResult]
    created_at: datetime


class NetworkScanSummary(BaseModel):
    id: str
    status: str
    target: str | None = None
    engine_used: str | None = None
    open_count: int = 0
    total_checked: int = 0
    summary: dict[str, Any]
    created_at: datetime
