import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.database.session import get_db
from app.engines.phishing_email import analyze_email
from app.engines.phishing_url import analyze_url
from app.engines.siem_correlation import ingest_and_correlate
from app.models.scans import ScanResult
from app.repositories.scan_repository import ScanRepository
from app.services.auth_service import UserRecord

router = APIRouter(prefix="/tools/phishing-detector", tags=["phishing-detector"])
TOOL_NAME = "phishing-detector"


class AnalyzeUrlRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    inspect_redirects: bool = False


class AnalyzeEmailRequest(BaseModel):
    raw_headers: str = Field(default="", max_length=65536)
    subject: str = Field(default="", max_length=512)
    body: str = Field(default="", max_length=131072)
    attachments: list[str] = Field(default_factory=list, max_length=25)


def _persist_analysis(
    db: Session,
    *,
    user_id: str,
    kind: str,
    target_label: str,
    risk_score: int,
    risk_level: str,
    details: dict[str, Any],
) -> str:
    repo = ScanRepository(db)
    session = repo.create_session(
        tool_name=TOOL_NAME,
        created_by_id=uuid.UUID(user_id),
        authorization_confirmed=True,
        config={"kind": kind},
        status="completed",
    )
    session.started_at = datetime.now(UTC)
    session.completed_at = datetime.now(UTC)
    session.summary = {
        "kind": kind,
        "target": target_label[:255],
        "risk_score": risk_score,
        "risk_level": risk_level,
    }
    db.commit()

    repo.add_results(
        [
            ScanResult(
                scan_session_id=session.id,
                host=target_label[:255] or kind,
                state=risk_level,
                service=kind,
                severity=risk_level,
                details={"risk_score": risk_score, "indicators": details.get("indicators", [])},
            )
        ]
    )

    if risk_level in {"high", "critical"}:
        ingest_and_correlate(
            db,
            source_tool=TOOL_NAME,
            event_type=f"phishing.{kind}_detected",
            severity=risk_level,
            message=f"High-risk phishing indicators ({risk_score}/100) for {target_label[:120]}",
            payload={"scan_session_id": str(session.id), "risk_score": risk_score},
        )
    return str(session.id)


@router.post("/analyze-url")
async def analyze_url_endpoint(
    payload: AnalyzeUrlRequest,
    user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = await analyze_url(payload.url, inspect_redirects=payload.inspect_redirects)
    analysis_id = _persist_analysis(
        db,
        user_id=user.id,
        kind="url",
        target_label=result["hostname"] or payload.url,
        risk_score=int(result["risk_score"]),
        risk_level=str(result["risk_level"]),
        details=result,
    )
    return {"id": analysis_id, **result}


@router.post("/analyze-email")
async def analyze_email_endpoint(
    payload: AnalyzeEmailRequest,
    user: UserRecord = Depends(require_permission("tools:use")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = await analyze_email(
        raw_headers=payload.raw_headers,
        subject=payload.subject,
        body=payload.body,
        attachments=payload.attachments,
    )
    label = result.get("from_domain") or result.get("subject") or "email-sample"
    analysis_id = _persist_analysis(
        db,
        user_id=user.id,
        kind="email",
        target_label=str(label),
        risk_score=int(result["risk_score"]),
        risk_level=str(result["risk_level"]),
        details=result,
    )
    return {"id": analysis_id, **result}


@router.get("/history")
def list_history(
    limit: int = Query(default=25, ge=1, le=100),
    _user: UserRecord = Depends(require_permission("scans:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = ScanRepository(db).list_recent(tool_name=TOOL_NAME, limit=limit)
    return [
        {
            "id": str(s.id),
            "kind": (s.summary or {}).get("kind", "unknown"),
            "target": (s.summary or {}).get("target", ""),
            "risk_score": int((s.summary or {}).get("risk_score", 0)),
            "risk_level": (s.summary or {}).get("risk_level", "info"),
            "created_at": s.created_at.isoformat(),
        }
        for s in rows
    ]
