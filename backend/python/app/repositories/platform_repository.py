import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.integrity import IntegrityRecord
from app.models.platform import Report, ToolSetting
from app.models.vulnerability import VulnerabilityFinding


class PlatformRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def add_vulnerability(
        self,
        *,
        asset: str,
        component: str,
        title: str,
        severity: str = "medium",
        cve_id: str | None = None,
        cvss_score: float | None = None,
        detected_version: str | None = None,
        confidence: str = "potential",
        remediation: str = "",
        references: dict[str, Any] | None = None,
        scan_session_id: uuid.UUID | None = None,
    ) -> VulnerabilityFinding:
        finding = VulnerabilityFinding(
            scan_session_id=scan_session_id,
            asset=asset,
            component=component,
            detected_version=detected_version,
            cve_id=cve_id,
            title=title,
            severity=severity,
            cvss_score=cvss_score,
            confidence=confidence,
            remediation=remediation,
            references=references or {},
        )
        self.db.add(finding)
        self.db.commit()
        self.db.refresh(finding)
        return finding

    def add_integrity_record(
        self,
        *,
        baseline_name: str,
        file_path: str,
        sha256_hash: str,
        file_size_bytes: int,
        change_status: str = "baseline",
        previous_hash: str | None = None,
        created_by_id: uuid.UUID | None = None,
    ) -> IntegrityRecord:
        record = IntegrityRecord(
            baseline_name=baseline_name,
            file_path=file_path,
            sha256_hash=sha256_hash,
            previous_hash=previous_hash,
            file_size_bytes=file_size_bytes,
            change_status=change_status,
            created_by_id=created_by_id,
        )
        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)
        return record

    def add_report(
        self,
        *,
        title: str,
        report_type: str,
        format: str = "json",
        source_tool: str | None = None,
        source_id: str | None = None,
        payload: dict[str, Any] | None = None,
        generated_by_id: uuid.UUID | None = None,
    ) -> Report:
        report = Report(
            title=title,
            report_type=report_type,
            format=format,
            source_tool=source_tool,
            source_id=source_id,
            payload=payload or {},
            generated_by_id=generated_by_id,
        )
        self.db.add(report)
        self.db.commit()
        self.db.refresh(report)
        return report

    def ensure_tool_setting(
        self,
        *,
        tool_id: str,
        display_name: str,
        enabled: bool = True,
        config: dict[str, Any] | None = None,
    ) -> ToolSetting:
        existing = self.db.scalar(select(ToolSetting).where(ToolSetting.tool_id == tool_id))
        if existing is not None:
            return existing
        setting = ToolSetting(
            tool_id=tool_id,
            display_name=display_name,
            enabled=enabled,
            config=config or {},
        )
        self.db.add(setting)
        self.db.commit()
        self.db.refresh(setting)
        return setting

    def list_tool_settings(self) -> list[ToolSetting]:
        return list(self.db.scalars(select(ToolSetting).order_by(ToolSetting.tool_id)).all())
