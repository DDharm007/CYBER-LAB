"""Initial CYBER//LAB schema (15 core tables).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
UUID_TYPE = sa.Uuid(as_uuid=True)


def upgrade() -> None:
    op.create_table(
        "roles",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("name", sa.String(32), nullable=False, unique=True),
        sa.Column("description", sa.String(255), nullable=False, server_default=""),
        sa.Column("permissions", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_roles_name", "roles", ["name"], unique=True)

    op.create_table(
        "users",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("email", sa.String(255), nullable=False, unique=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column(
            "role_id",
            UUID_TYPE,
            sa.ForeignKey("roles.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_role_id", "users", ["role_id"])

    op.create_table(
        "user_sessions",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("refresh_jti", sa.String(64), nullable=False, unique=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(255), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])
    op.create_index("ix_user_sessions_refresh_jti", "user_sessions", ["refresh_jti"], unique=True)

    op.create_table(
        "audit_logs",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "user_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=True),
        sa.Column("resource_id", sa.String(128), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(255), nullable=True),
        sa.Column("details", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
    )
    op.create_index("ix_audit_logs_user_id", "audit_logs", ["user_id"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])
    op.create_index("ix_audit_logs_action_created", "audit_logs", ["action", "created_at"])
    op.create_index("ix_audit_logs_status_created", "audit_logs", ["status", "created_at"])

    op.create_table(
        "scan_sessions",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("tool_name", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column(
            "created_by_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "authorization_confirmed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column("config", JSON_TYPE, nullable=False),
        sa.Column("summary", JSON_TYPE, nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_sessions_tool_name", "scan_sessions", ["tool_name"])
    op.create_index("ix_scan_sessions_status", "scan_sessions", ["status"])
    op.create_index("ix_scan_sessions_created_by_id", "scan_sessions", ["created_by_id"])
    op.create_index("ix_scan_sessions_tool_status", "scan_sessions", ["tool_name", "status"])

    op.create_table(
        "scan_targets",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "scan_session_id",
            UUID_TYPE,
            sa.ForeignKey("scan_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("target", sa.String(255), nullable=False),
        sa.Column("target_type", sa.String(32), nullable=False, server_default="ip"),
        sa.Column("status", sa.String(32), nullable=False, server_default="queued"),
        sa.Column("expanded_host_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_targets_scan_session_id", "scan_targets", ["scan_session_id"])
    op.create_index("ix_scan_targets_target", "scan_targets", ["target"])

    op.create_table(
        "scan_results",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "scan_session_id",
            UUID_TYPE,
            sa.ForeignKey("scan_sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(16), nullable=True),
        sa.Column("state", sa.String(32), nullable=False, server_default="info"),
        sa.Column("service", sa.String(128), nullable=True),
        sa.Column("banner", sa.String(512), nullable=True),
        sa.Column("severity", sa.String(16), nullable=False, server_default="info"),
        sa.Column("details", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_results_scan_session_id", "scan_results", ["scan_session_id"])
    op.create_index("ix_scan_results_host", "scan_results", ["host"])
    op.create_index("ix_scan_results_severity", "scan_results", ["severity"])
    op.create_index(
        "ix_scan_results_session_severity", "scan_results", ["scan_session_id", "severity"]
    )

    op.create_table(
        "security_events",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("source_tool", sa.String(64), nullable=False),
        sa.Column("event_type", sa.String(100), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False, server_default="info"),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("actor", sa.String(128), nullable=True),
        sa.Column("payload", JSON_TYPE, nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_events_source_tool", "security_events", ["source_tool"])
    op.create_index("ix_security_events_event_type", "security_events", ["event_type"])
    op.create_index("ix_security_events_severity", "security_events", ["severity"])
    op.create_index("ix_security_events_source_ip", "security_events", ["source_ip"])
    op.create_index("ix_security_events_occurred_at", "security_events", ["occurred_at"])
    op.create_index(
        "ix_security_events_source_occurred", "security_events", ["source_tool", "occurred_at"]
    )
    op.create_index(
        "ix_security_events_severity_occurred", "security_events", ["severity", "occurred_at"]
    )

    op.create_table(
        "detected_threats",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "source_event_id",
            UUID_TYPE,
            sa.ForeignKey("security_events.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("rule_id", sa.String(64), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        sa.Column("source_tool", sa.String(64), nullable=False),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("indicators", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_detected_threats_source_event_id", "detected_threats", ["source_event_id"])
    op.create_index("ix_detected_threats_rule_id", "detected_threats", ["rule_id"])
    op.create_index("ix_detected_threats_severity", "detected_threats", ["severity"])
    op.create_index("ix_detected_threats_status", "detected_threats", ["status"])
    op.create_index("ix_detected_threats_source_tool", "detected_threats", ["source_tool"])
    op.create_index("ix_detected_threats_source_ip", "detected_threats", ["source_ip"])
    op.create_index(
        "ix_detected_threats_severity_status", "detected_threats", ["severity", "status"]
    )

    op.create_table(
        "vulnerability_findings",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "scan_session_id",
            UUID_TYPE,
            sa.ForeignKey("scan_sessions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("asset", sa.String(255), nullable=False),
        sa.Column("component", sa.String(255), nullable=False),
        sa.Column("detected_version", sa.String(64), nullable=True),
        sa.Column("cve_id", sa.String(64), nullable=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("confidence", sa.String(32), nullable=False, server_default="potential"),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        sa.Column("remediation", sa.Text(), nullable=False, server_default=""),
        sa.Column("references", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_vulnerability_findings_scan_session_id", "vulnerability_findings", ["scan_session_id"]
    )
    op.create_index("ix_vulnerability_findings_asset", "vulnerability_findings", ["asset"])
    op.create_index("ix_vulnerability_findings_cve_id", "vulnerability_findings", ["cve_id"])
    op.create_index("ix_vulnerability_findings_severity", "vulnerability_findings", ["severity"])
    op.create_index("ix_vulnerability_findings_status", "vulnerability_findings", ["status"])
    op.create_index("ix_vuln_findings_cve_asset", "vulnerability_findings", ["cve_id", "asset"])
    op.create_index(
        "ix_vuln_findings_severity_status", "vulnerability_findings", ["severity", "status"]
    )

    op.create_table(
        "integrity_records",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("baseline_name", sa.String(128), nullable=False),
        sa.Column("file_path", sa.String(1024), nullable=False),
        sa.Column("sha256_hash", sa.String(64), nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=True),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("change_status", sa.String(32), nullable=False, server_default="baseline"),
        sa.Column(
            "created_by_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_integrity_records_baseline_name", "integrity_records", ["baseline_name"])
    op.create_index("ix_integrity_records_change_status", "integrity_records", ["change_status"])
    op.create_index("ix_integrity_records_checked_at", "integrity_records", ["checked_at"])
    op.create_index(
        "ix_integrity_baseline_path", "integrity_records", ["baseline_name", "file_path"]
    )
    op.create_index(
        "ix_integrity_status_checked", "integrity_records", ["change_status", "checked_at"]
    )

    op.create_table(
        "incidents",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("incident_key", sa.String(32), nullable=False, unique=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        sa.Column("category", sa.String(64), nullable=False, server_default="general"),
        sa.Column(
            "owner_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("containment_checklist", JSON_TYPE, nullable=False),
        sa.Column("remediation_checklist", JSON_TYPE, nullable=False),
        sa.Column("timeline", JSON_TYPE, nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incidents_incident_key", "incidents", ["incident_key"], unique=True)
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_owner_id", "incidents", ["owner_id"])
    op.create_index("ix_incidents_severity_status", "incidents", ["severity", "status"])

    op.create_table(
        "incident_evidence",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column(
            "incident_id",
            UUID_TYPE,
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("evidence_type", sa.String(64), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("content", sa.Text(), nullable=False, server_default=""),
        sa.Column("sha256_hash", sa.String(64), nullable=True),
        sa.Column("metadata", JSON_TYPE, nullable=False),
        sa.Column(
            "added_by_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incident_evidence_incident_id", "incident_evidence", ["incident_id"])

    op.create_table(
        "reports",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("report_type", sa.String(64), nullable=False),
        sa.Column("format", sa.String(16), nullable=False, server_default="json"),
        sa.Column("source_tool", sa.String(64), nullable=True),
        sa.Column("source_id", sa.String(128), nullable=True),
        sa.Column(
            "generated_by_id",
            UUID_TYPE,
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("payload", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_reports_report_type", "reports", ["report_type"])
    op.create_index("ix_reports_source_tool", "reports", ["source_tool"])
    op.create_index("ix_reports_created_at", "reports", ["created_at"])

    op.create_table(
        "tool_settings",
        sa.Column("id", UUID_TYPE, primary_key=True, nullable=False),
        sa.Column("tool_id", sa.String(64), nullable=False, unique=True),
        sa.Column("display_name", sa.String(128), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("config", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_tool_settings_tool_id", "tool_settings", ["tool_id"], unique=True)


def downgrade() -> None:
    op.drop_table("tool_settings")
    op.drop_table("reports")
    op.drop_table("incident_evidence")
    op.drop_table("incidents")
    op.drop_table("integrity_records")
    op.drop_table("vulnerability_findings")
    op.drop_table("detected_threats")
    op.drop_table("security_events")
    op.drop_table("scan_results")
    op.drop_table("scan_targets")
    op.drop_table("scan_sessions")
    op.drop_table("audit_logs")
    op.drop_table("user_sessions")
    op.drop_table("users")
    op.drop_table("roles")
