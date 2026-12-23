import pytest
from app.api.v1.auth import get_audit_store, get_auth_store
from app.core.rate_limit import auth_rate_limiter
from app.main import create_app
from app.services.audit_service import InMemoryAuditStore
from app.services.auth_service import InMemoryAuthStore
from fastapi.testclient import TestClient


@pytest.fixture()
def rbac_env():
    auth_store = InMemoryAuthStore()
    audit_store = InMemoryAuditStore()
    auth_rate_limiter.reset()
    app = create_app()
    app.dependency_overrides[get_auth_store] = lambda: auth_store
    app.dependency_overrides[get_audit_store] = lambda: audit_store
    client = TestClient(app)
    yield client, auth_store, audit_store
    app.dependency_overrides.clear()
    auth_rate_limiter.reset()


def _register(client: TestClient, email: str, username: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "username": username, "password": "Str0ng!Pass123"},
    )
    assert res.status_code == 201
    return res.json()


def test_rbac_role_enforcement_and_last_admin_protection(rbac_env) -> None:
    client, _, _ = rbac_env
    admin = _register(client, "admin@cyberlab.example", "admin_one")
    analyst = _register(client, "analyst@cyberlab.example", "analyst_one")

    admin_hdr = {"Authorization": f"Bearer {admin['tokens']['access_token']}"}
    analyst_hdr = {"Authorization": f"Bearer {analyst['tokens']['access_token']}"}

    # Analyst forbidden from admin endpoints
    assert client.get("/api/v1/admin/users", headers=analyst_hdr).status_code == 403
    assert client.get("/api/v1/admin/audit-logs", headers=analyst_hdr).status_code == 403

    # Admin can list users
    users_res = client.get("/api/v1/admin/users", headers=admin_hdr)
    assert users_res.status_code == 200
    assert len(users_res.json()) == 2

    # Admin cannot demote the last active admin
    demote_self = client.patch(
        f"/api/v1/admin/users/{admin['user']['id']}/role",
        json={"role": "viewer"},
        headers=admin_hdr,
    )
    assert demote_self.status_code == 400
    assert demote_self.json()["error"]["code"] == "LAST_ADMIN"

    # Admin can demote analyst to viewer
    demote_analyst = client.patch(
        f"/api/v1/admin/users/{analyst['user']['id']}/role",
        json={"role": "viewer"},
        headers=admin_hdr,
    )
    assert demote_analyst.status_code == 200
    assert demote_analyst.json()["role"] == "viewer"


def test_session_listing_revocation_and_sanitized_audit_logs(rbac_env) -> None:
    client, _, audit_store = rbac_env
    admin = _register(client, "root@cyberlab.example", "root_admin")
    hdr = {"Authorization": f"Bearer {admin['tokens']['access_token']}"}

    # Trigger a failed login to verify audit trail
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "root@cyberlab.example", "password": "BadPassword!123"},
    )
    assert bad.status_code == 401

    sessions = client.get("/api/v1/auth/sessions", headers=hdr)
    assert sessions.status_code == 200
    sess_id = sessions.json()[0]["id"]

    revoked = client.delete(f"/api/v1/auth/sessions/{sess_id}", headers=hdr)
    assert revoked.status_code == 200

    # Revoked session cannot refresh
    refresh = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": admin["tokens"]["refresh_token"]},
    )
    assert refresh.status_code == 401

    logs_res = client.get("/api/v1/admin/audit-logs", headers=hdr)
    assert logs_res.status_code == 200
    actions = [entry["action"] for entry in logs_res.json()]
    assert "auth.register" in actions
    assert "auth.login" in actions
    assert "session.revoked" in actions

    # Verify zero plaintext password leakage in audit logs
    serialized = str([e.metadata for e in audit_store.list_entries()])
    assert "Str0ng!Pass123" not in serialized
    assert "BadPassword!123" not in serialized
