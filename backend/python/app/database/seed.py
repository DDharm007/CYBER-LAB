"""Idempotent database seeder for system roles and tool metadata.

Intentionally NEVER seeds fabricated security alerts, scans, or incidents.
"""

from sqlalchemy.orm import Session

from app.database.session import get_session_factory
from app.repositories.platform_repository import PlatformRepository
from app.repositories.user_repository import UserRepository
from app.services.auth_service import DEFAULT_ROLE_PERMISSIONS

SYSTEM_ROLES = [
    ("admin", "Full platform administration, RBAC, audit logs, and security operations"),
    ("analyst", "Execute authorised security tools, manage alerts, incidents, and exports"),
    ("viewer", "Read-only access to dashboards, scan summaries, SIEM events, and reports"),
]

SYSTEM_TOOLS = [
    ("network-scanner", "Network Scanner"),
    ("password-analyzer", "Password Analyzer"),
    ("phishing-detector", "Phishing Detector"),
    ("log-analyzer", "Log Analyzer"),
    ("file-integrity", "File Integrity Monitor"),
    ("mini-siem", "Mini SIEM"),
    ("brute-force", "Brute-Force Detector"),
    ("vulnerability-assessment", "Vulnerability Assessment"),
    ("port-scanner", "Python Port Scanner"),
    ("incident-response", "Incident Response"),
]


def seed_defaults(db: Session) -> None:
    user_repo = UserRepository(db)
    for role_name, description in SYSTEM_ROLES:
        user_repo.ensure_role(
            name=role_name,
            description=description,
            permissions=DEFAULT_ROLE_PERMISSIONS[role_name],  # type: ignore[index]
        )

    platform_repo = PlatformRepository(db)
    for tool_id, display_name in SYSTEM_TOOLS:
        platform_repo.ensure_tool_setting(
            tool_id=tool_id,
            display_name=display_name,
            enabled=True,
            config={},
        )


def main() -> None:
    with get_session_factory()() as db:
        seed_defaults(db)


if __name__ == "__main__":
    main()
