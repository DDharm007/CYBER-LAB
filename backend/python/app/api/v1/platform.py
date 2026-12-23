from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.database.session import get_db
from app.models.incidents import Incident
from app.models.scans import ScanResult, ScanSession
from app.models.siem import DetectedThreat
from app.models.vulnerability import VulnerabilityFinding
from app.services.auth_service import UserRecord
from app.services.severity import normalize_severity, severity_rank

router = APIRouter(prefix="/platform", tags=["platform"])


@router.get("/findings")
def list_unified_findings(
    severity: str | None = Query(default=None),
    tool: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserRecord = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    for threat in db.scalars(select(DetectedThreat).limit(limit)).all():
        items.append(
            {
                "id": str(threat.id),
                "kind": "threat",
                "source_tool": threat.source_tool,
                "title": threat.title,
                "severity": normalize_severity(threat.severity),
                "status": threat.status,
                "target": threat.source_ip or "siem",
                "timestamp": threat.created_at.isoformat(),
            }
        )

    for vuln in db.scalars(select(VulnerabilityFinding).limit(limit)).all():
        items.append(
            {
                "id": str(vuln.id),
                "kind": "vulnerability",
                "source_tool": "vulnerability-assessment",
                "title": f"{vuln.cve_id or 'Advisory'}: {vuln.title}",
                "severity": normalize_severity(vuln.severity),
                "status": vuln.status,
                "target": f"{vuln.asset}/{vuln.component}",
                "timestamp": vuln.created_at.isoformat(),
            }
        )

    scan_stmt = select(ScanResult).where(ScanResult.severity.in_(["medium", "high", "critical"]))
    for sr in db.scalars(scan_stmt.limit(limit)).all():
        items.append(
            {
                "id": str(sr.id),
                "kind": "scan_finding",
                "source_tool": sr.service or "scanner",
                "title": f"{sr.state} — {sr.banner or sr.host}",
                "severity": normalize_severity(sr.severity),
                "status": sr.state,
                "target": f"{sr.host}:{sr.port}" if sr.port else sr.host,
                "timestamp": sr.created_at.isoformat(),
            }
        )

    if severity:
        target_sev = normalize_severity(severity)
        items = [i for i in items if i["severity"] == target_sev]
    if tool:
        items = [i for i in items if i["source_tool"] == tool]

    items.sort(key=lambda i: (severity_rank(i["severity"]), i["timestamp"]), reverse=False)
    return items[:limit]


@router.get("/activity")
def list_unified_activity(
    limit: int = Query(default=50, ge=1, le=200),
    _user: UserRecord = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    feed: list[dict[str, Any]] = []

    for s in db.scalars(
        select(ScanSession).order_by(ScanSession.created_at.desc()).limit(limit)
    ).all():
        feed.append(
            {
                "id": str(s.id),
                "kind": "operation",
                "source_tool": s.tool_name,
                "title": f"{s.tool_name} ({s.status})",
                "status": s.status,
                "timestamp": s.created_at.isoformat(),
            }
        )

    for inc in db.scalars(
        select(Incident).order_by(Incident.created_at.desc()).limit(limit)
    ).all():
        feed.append(
            {
                "id": str(inc.id),
                "kind": "incident",
                "source_tool": "incident-response",
                "title": f"{inc.incident_key}: {inc.title}",
                "status": inc.status,
                "timestamp": inc.created_at.isoformat(),
            }
        )

    feed.sort(key=lambda x: x["timestamp"], reverse=True)
    return feed[:limit]
