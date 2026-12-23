from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLiteral = Literal["critical", "high", "medium", "low", "info"]
IncidentStatusLiteral = Literal["open", "investigating", "contained", "remediated", "closed"]


class ChecklistItem(BaseModel):
    id: str
    label: str
    done: bool = False


class CreateIncidentRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=5000)
    severity: SeverityLiteral = "medium"
    category: str = Field(default="general", max_length=64)
    owner_id: str | None = None


class UpdateIncidentRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    severity: SeverityLiteral | None = None
    status: IncidentStatusLiteral | None = None
    category: str | None = Field(default=None, max_length=64)
    owner_id: str | None = None
    containment_checklist: list[ChecklistItem] | None = None
    remediation_checklist: list[ChecklistItem] | None = None


class AddEvidenceRequest(BaseModel):
    evidence_type: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=2, max_length=255)
    content: str = Field(min_length=1, max_length=100_000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AddNoteRequest(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class EvidencePublic(BaseModel):
    id: str
    evidence_type: str
    title: str
    content: str
    sha256_hash: str | None = None
    metadata: dict[str, Any]
    created_at: datetime


class IncidentPublic(BaseModel):
    id: str
    incident_key: str
    title: str
    description: str
    severity: str
    status: str
    category: str
    owner_id: str | None = None
    containment_checklist: list[dict[str, Any]]
    remediation_checklist: list[dict[str, Any]]
    timeline: list[dict[str, Any]]
    resolved_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class IncidentDetailPublic(IncidentPublic):
    evidence: list[EvidencePublic]
