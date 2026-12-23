from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.siem import DetectedThreat, SecurityEvent
from app.repositories.siem_repository import SiemRepository

CORRELATION_RULES: list[dict[str, str]] = [
    {
        "rule_id": "SIEM-001",
        "name": "MULTI_FAILED_AUTH",
        "severity": "high",
        "window": "10m",
        "description": "Triggers when >= 5 auth-failure events originate from one IP in 10 min.",
    },
    {
        "rule_id": "SIEM-002",
        "name": "CRITICAL_EVENT",
        "severity": "critical",
        "window": "instant",
        "description": "Triggers immediately on any event ingested with critical severity.",
    },
    {
        "rule_id": "SIEM-003",
        "name": "PHISHING_CAMPAIGN",
        "severity": "high",
        "window": "30m",
        "description": "Triggers when >= 2 high/critical phishing events occur within 30 min.",
    },
    {
        "rule_id": "SIEM-004",
        "name": "INTEGRITY_DRIFT",
        "severity": "high",
        "window": "instant",
        "description": "Triggers when File Integrity Monitor reports baseline drift.",
    },
    {
        "rule_id": "SIEM-005",
        "name": "MULTI_VECTOR_SOURCE",
        "severity": "critical",
        "window": "30m",
        "description": "Triggers when one source IP triggers >= 2 distinct tools in 30 min.",
    },
]


def _evaluate_rules(db: Session, event: SecurityEvent) -> list[DetectedThreat]:
    repo = SiemRepository(db)
    created: list[DetectedThreat] = []
    now = event.occurred_at if event.occurred_at.tzinfo else event.occurred_at.replace(tzinfo=UTC)

    # SIEM-002: Critical event
    if event.severity == "critical":
        created.append(
            repo.record_threat(
                rule_id="SIEM-002",
                title=f"Critical event from {event.source_tool}",
                severity="critical",
                source_tool=event.source_tool,
                source_event_id=event.id,
                source_ip=event.source_ip,
                description=event.message,
                indicators={"event_type": event.event_type},
            )
        )

    # SIEM-004: Integrity drift
    if event.event_type == "integrity.drift_detected":
        created.append(
            repo.record_threat(
                rule_id="SIEM-004",
                title="File integrity baseline drift detected",
                severity="high",
                source_tool=event.source_tool,
                source_event_id=event.id,
                source_ip=event.source_ip,
                description=event.message,
                indicators=event.payload or {},
            )
        )

    # SIEM-001: Multi failed auth from same IP in 10 min
    if event.source_ip and "fail" in event.event_type.lower():
        cutoff = now - timedelta(minutes=10)
        count = int(
            db.scalar(
                select(func.count(SecurityEvent.id)).where(
                    SecurityEvent.source_ip == event.source_ip,
                    SecurityEvent.occurred_at >= cutoff,
                    SecurityEvent.event_type.ilike("%fail%"),
                )
            )
            or 0
        )
        if count == 5:
            created.append(
                repo.record_threat(
                    rule_id="SIEM-001",
                    title=f"Repeated auth failures from {event.source_ip}",
                    severity="high",
                    source_tool=event.source_tool,
                    source_event_id=event.id,
                    source_ip=event.source_ip,
                    description=f"{count} authentication failure events observed in 10 minutes.",
                    indicators={"failed_count": count, "window": "10m"},
                )
            )

    # SIEM-003: Phishing campaign (>= 2 high/critical phishing events in 30 min)
    if (
        event.source_tool == "phishing-detector"
        and event.severity in {"high", "critical"}
    ):
        cutoff = now - timedelta(minutes=30)
        phish_count = int(
            db.scalar(
                select(func.count(SecurityEvent.id)).where(
                    SecurityEvent.source_tool == "phishing-detector",
                    SecurityEvent.severity.in_(["high", "critical"]),
                    SecurityEvent.occurred_at >= cutoff,
                )
            )
            or 0
        )
        if phish_count == 2:
            created.append(
                repo.record_threat(
                    rule_id="SIEM-003",
                    title="Potential phishing campaign detected",
                    severity="high",
                    source_tool=event.source_tool,
                    source_event_id=event.id,
                    description=(
                        f"{phish_count} high-risk phishing detections recorded within 30 minutes."
                    ),
                    indicators={"phishing_count": phish_count, "window": "30m"},
                )
            )

    # SIEM-005: Same source IP across >= 2 tools in 30 min
    if event.source_ip:
        cutoff = now - timedelta(minutes=30)
        tools = list(
            db.scalars(
                select(func.distinct(SecurityEvent.source_tool)).where(
                    SecurityEvent.source_ip == event.source_ip,
                    SecurityEvent.occurred_at >= cutoff,
                )
            ).all()
        )
        if len(tools) >= 2:
            existing = db.scalar(
                select(DetectedThreat.id).where(
                    DetectedThreat.rule_id == "SIEM-005",
                    DetectedThreat.source_ip == event.source_ip,
                    DetectedThreat.created_at >= cutoff,
                )
            )
            if existing is None:
                created.append(
                    repo.record_threat(
                        rule_id="SIEM-005",
                        title=f"Cross-tool activity from {event.source_ip}",
                        severity="critical",
                        source_tool="mini-siem",
                        source_event_id=event.id,
                        source_ip=event.source_ip,
                        description=f"Source IP observed across tools: {', '.join(sorted(tools))}",
                        indicators={"tools": sorted(tools), "window": "30m"},
                    )
                )

    return created


def ingest_and_correlate(
    db: Session,
    *,
    source_tool: str,
    event_type: str,
    severity: str,
    message: str,
    source_ip: str | None = None,
    actor: str | None = None,
    payload: dict[str, Any] | None = None,
    occurred_at: datetime | None = None,
) -> tuple[SecurityEvent, list[DetectedThreat]]:
    event = SiemRepository(db).record_event(
        source_tool=source_tool,
        event_type=event_type,
        severity=severity,
        message=message,
        source_ip=source_ip,
        actor=actor,
        payload=payload,
        occurred_at=occurred_at,
    )
    alerts = _evaluate_rules(db, event)
    return event, alerts
