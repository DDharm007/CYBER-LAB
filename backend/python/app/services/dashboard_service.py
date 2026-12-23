from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.incidents import Incident
from app.models.integrity import IntegrityRecord
from app.models.platform import ToolSetting
from app.models.scans import ScanSession
from app.models.siem import DetectedThreat, SecurityEvent
from app.models.vulnerability import VulnerabilityFinding
from app.schemas.dashboard import (
    ActiveIncidentItem,
    DashboardAnalyticsResponse,
    DashboardMetrics,
    DashboardOverviewResponse,
    RecentEventItem,
    RecentScanItem,
    SeverityBucket,
    ToolStatusItem,
    ToolVolumeBucket,
)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

TOOL_ENGINES: dict[str, str] = {
    "network-scanner": "Rust / Python",
    "password-analyzer": "Python",
    "phishing-detector": "Python",
    "log-analyzer": "Python",
    "file-integrity": "Rust / Python",
    "mini-siem": "Python",
    "brute-force": "Python",
    "vulnerability-assessment": "Python",
    "port-scanner": "Python",
    "incident-response": "Python",
}


class DashboardService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_overview(self) -> DashboardOverviewResponse:
        total_scans = int(self.db.scalar(select(func.count(ScanSession.id))) or 0)
        open_threats = int(
            self.db.scalar(
                select(func.count(DetectedThreat.id)).where(
                    DetectedThreat.status.in_(["open", "investigating"])
                )
            )
            or 0
        )
        vulnerability_findings = int(
            self.db.scalar(
                select(func.count(VulnerabilityFinding.id)).where(
                    VulnerabilityFinding.status.in_(["open", "confirmed"])
                )
            )
            or 0
        )
        active_incidents = int(
            self.db.scalar(
                select(func.count(Incident.id)).where(
                    Incident.status.notin_(["resolved", "closed"])
                )
            )
            or 0
        )
        total_events = int(self.db.scalar(select(func.count(SecurityEvent.id))) or 0)
        integrity_baselines = int(
            self.db.scalar(select(func.count(func.distinct(IntegrityRecord.baseline_name)))) or 0
        )

        recent_scan_rows = self.db.scalars(
            select(ScanSession).order_by(ScanSession.created_at.desc()).limit(8)
        ).all()
        recent_event_rows = self.db.scalars(
            select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(10)
        ).all()
        active_incident_rows = self.db.scalars(
            select(Incident)
            .where(Incident.status.notin_(["resolved", "closed"]))
            .order_by(Incident.created_at.desc())
            .limit(6)
        ).all()

        return DashboardOverviewResponse(
            metrics=DashboardMetrics(
                total_scans=total_scans,
                open_threats=open_threats,
                vulnerability_findings=vulnerability_findings,
                active_incidents=active_incidents,
                total_events=total_events,
                integrity_baselines=integrity_baselines,
            ),
            recent_scans=[
                RecentScanItem(
                    id=str(s.id),
                    tool_name=s.tool_name,
                    status=s.status,
                    authorization_confirmed=s.authorization_confirmed,
                    summary=s.summary or {},
                    created_at=s.created_at,
                )
                for s in recent_scan_rows
            ],
            recent_events=[
                RecentEventItem(
                    id=str(e.id),
                    source_tool=e.source_tool,
                    event_type=e.event_type,
                    severity=e.severity,
                    message=e.message,
                    source_ip=e.source_ip,
                    occurred_at=e.occurred_at,
                )
                for e in recent_event_rows
            ],
            active_incidents=[
                ActiveIncidentItem(
                    id=str(i.id),
                    incident_key=i.incident_key,
                    title=i.title,
                    severity=i.severity,
                    status=i.status,
                    created_at=i.created_at,
                )
                for i in active_incident_rows
            ],
        )

    def get_analytics(self) -> DashboardAnalyticsResponse:
        counts: dict[str, int] = dict.fromkeys(SEVERITY_ORDER, 0)

        for model in (DetectedThreat, VulnerabilityFinding, SecurityEvent):
            rows = self.db.execute(
                select(model.severity, func.count(model.id)).group_by(model.severity)
            ).all()
            for sev, cnt in rows:
                key = str(sev).lower()
                counts[key] = counts.get(key, 0) + int(cnt)

        volume_rows = self.db.execute(
            select(ScanSession.tool_name, func.count(ScanSession.id))
            .group_by(ScanSession.tool_name)
            .order_by(func.count(ScanSession.id).desc())
        ).all()

        return DashboardAnalyticsResponse(
            severity_breakdown=[
                SeverityBucket(severity=sev, count=counts.get(sev, 0)) for sev in SEVERITY_ORDER
            ],
            scan_volume_by_tool=[
                ToolVolumeBucket(tool_name=str(name), count=int(cnt)) for name, cnt in volume_rows
            ],
        )

    def get_tool_status_items(self, rust_status: str) -> list[ToolStatusItem]:
        settings = self.db.scalars(select(ToolSetting).order_by(ToolSetting.tool_id)).all()
        items: list[ToolStatusItem] = []
        for s in settings:
            engine = TOOL_ENGINES.get(s.tool_id, "Python")
            if not s.enabled:
                state = "disabled"
            elif "Rust" in engine and rust_status != "online":
                state = "fallback"
            else:
                state = "ready"
            items.append(
                ToolStatusItem(
                    tool_id=s.tool_id,
                    display_name=s.display_name,
                    enabled=s.enabled,
                    engine=engine,
                    status=state,
                )
            )
        return items
