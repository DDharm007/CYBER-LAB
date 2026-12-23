from pathlib import Path

from alembic import command
from alembic.config import Config
from app import models as _models  # noqa: F401
from app.database.base import Base
from app.database.seed import seed_defaults
from app.models.scans import ScanResult
from app.repositories.incident_repository import IncidentRepository
from app.repositories.platform_repository import PlatformRepository
from app.repositories.scan_repository import ScanRepository
from app.repositories.siem_repository import SiemRepository
from app.repositories.user_repository import UserRepository
from sqlalchemy import create_engine, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

EXPECTED_TABLES = {
    "roles",
    "users",
    "user_sessions",
    "audit_logs",
    "scan_sessions",
    "scan_targets",
    "scan_results",
    "security_events",
    "detected_threats",
    "vulnerability_findings",
    "integrity_records",
    "incidents",
    "incident_evidence",
    "reports",
    "tool_settings",
}


def test_all_15_tables_compile_cleanly_for_postgresql() -> None:
    actual = set(Base.metadata.tables.keys())
    assert actual == EXPECTED_TABLES

    pg_dialect = postgresql.dialect()
    for name, table in Base.metadata.tables.items():
        ddl = str(CreateTable(table).compile(dialect=pg_dialect))
        assert f"CREATE TABLE {name}" in ddl
        assert "UUID" in ddl
        assert "TIMESTAMP WITH TIME ZONE" in ddl


def test_alembic_upgrade_downgrade_upgrade(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    db_file = tmp_path / "alembic_test.db"
    url = f"sqlite:///{db_file.as_posix()}"

    cfg = Config(str(repo_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(repo_root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)

    command.upgrade(cfg, "head")
    engine = create_engine(url)
    assert set(inspect(engine).get_table_names()) >= EXPECTED_TABLES
    engine.dispose()

    command.downgrade(cfg, "base")
    engine = create_engine(url)
    remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert remaining == set()
    engine.dispose()

    command.upgrade(cfg, "head")
    engine = create_engine(url)
    assert set(inspect(engine).get_table_names()) >= EXPECTED_TABLES
    engine.dispose()


def test_repositories_crud_and_idempotent_seed(db_session) -> None:
    # Seed twice to verify idempotency
    seed_defaults(db_session)
    platform_repo = PlatformRepository(db_session)
    assert len(platform_repo.list_tool_settings()) == 10

    user_repo = UserRepository(db_session)
    user = user_repo.create_user(
        email="ops@cyberlab.example",
        username="ops_lead",
        password_hash="argon2-hash",
        role_name="admin",
    )

    # Scan repository
    scan_repo = ScanRepository(db_session)
    scan = scan_repo.create_session(
        tool_name="network-scanner",
        created_by_id=user.id,
        authorization_confirmed=True,
        config={"ports": "22,80,443"},
        status="completed",
    )
    scan_repo.add_target(scan_session_id=scan.id, target="192.168.1.10")
    scan_repo.add_results(
        [
            ScanResult(
                scan_session_id=scan.id,
                host="192.168.1.10",
                port=22,
                protocol="tcp",
                state="open",
                service="ssh",
                severity="info",
                details={},
            )
        ]
    )
    assert scan_repo.count_all(tool_name="network-scanner") == 1

    # SIEM repository
    siem_repo = SiemRepository(db_session)
    event = siem_repo.record_event(
        source_tool="log-analyzer",
        event_type="auth.failed_burst",
        severity="high",
        message="Multiple failed SSH attempts",
        source_ip="192.168.1.50",
    )
    threat = siem_repo.record_threat(
        rule_id="BF-001",
        title="Possible SSH brute force",
        severity="high",
        source_tool="brute-force",
        source_event_id=event.id,
        source_ip="192.168.1.50",
    )
    assert threat.source_event_id == event.id
    assert siem_repo.severity_counts() == {"high": 1}

    # Incident repository
    inc_repo = IncidentRepository(db_session)
    incident = inc_repo.create_incident(
        title="SSH Brute Force Investigation",
        severity="high",
        owner_id=user.id,
    )
    assert incident.incident_key.startswith("INC-")
    evidence = inc_repo.add_evidence(
        incident_id=incident.id,
        evidence_type="log_excerpt",
        title="auth.log snippet",
        content="Failed password for root",
    )
    assert evidence.incident_id == incident.id

    # Platform repository
    vuln = platform_repo.add_vulnerability(
        asset="192.168.1.10",
        component="openssh",
        title="Outdated OpenSSH version",
        severity="medium",
        cve_id="CVE-2024-0001",
        cvss_score=5.3,
        scan_session_id=scan.id,
    )
    assert vuln.cve_id == "CVE-2024-0001"
    integrity = platform_repo.add_integrity_record(
        baseline_name="etc-config",
        file_path="/etc/ssh/sshd_config",
        sha256_hash="a" * 64,
        file_size_bytes=2048,
        created_by_id=user.id,
    )
    assert integrity.change_status == "baseline"
    report = platform_repo.add_report(
        title="Initial Network Summary",
        report_type="scan",
        source_tool="network-scanner",
        source_id=str(scan.id),
        generated_by_id=user.id,
    )
    assert report.format == "json"
