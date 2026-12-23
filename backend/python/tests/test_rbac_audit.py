from app.repositories.user_repository import AuditRepository
from fastapi.testclient import TestClient


def _register(client: TestClient, email: str, username: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "username": username, "password": "Str0ng!Pass123"},
    )
    assert res.status_code == 201
    return res.json()


def test_rbac_role_enforcement_and_last_admin_protection(test_client: TestClient) -> None:
    admin = _register(test_client, "admin@cyberlab.example", "admin_one")
    analyst = _register(test_client, "analyst@cyberlab.example", "analyst_one")

    admin_hdr = {"Authorization": f"Bearer {admin['tokens']['access_token']}"}
    analyst_hdr = {"Authorization": f"Bearer {analyst['tokens']['access_token']}"}

    assert test_client.get("/api/v1/admin/users", headers=analyst_hdr).status_code == 403
    assert test_client.get("/api/v1/admin/audit-logs", headers=analyst_hdr).status_code == 403

    users_res = test_client.get("/api/v1/admin/users", headers=admin_hdr)
    assert users_res.status_code == 200
    assert len(users_res.json()) == 2

    demote_self = test_client.patch(
        f"/api/v1/admin/users/{admin['user']['id']}/role",
        json={"role": "viewer"},
        headers=admin_hdr,
    )
    assert demote_self.status_code == 400
    assert demote_self.json()["error"]["code"] == "LAST_ADMIN"

    demote_analyst = test_client.patch(
        f"/api/v1/admin/users/{analyst['user']['id']}/role",
        json={"role": "viewer"},
        headers=admin_hdr,
    )
    assert demote_analyst.status_code == 200
    assert demote_analyst.json()["role"] == "viewer"


def test_session_listing_revocation_and_sanitized_audit_logs(
    test_client: TestClient,
    db_session,
) -> None:
    admin = _register(test_client, "root@cyberlab.example", "root_admin")
    hdr = {"Authorization": f"Bearer {admin['tokens']['access_token']}"}

    bad = test_client.post(
        "/api/v1/auth/login",
        json={"email": "root@cyberlab.example", "password": "BadPassword!123"},
    )
    assert bad.status_code == 401

    sessions = test_client.get("/api/v1/auth/sessions", headers=hdr)
    assert sessions.status_code == 200
    sess_id = sessions.json()[0]["id"]

    revoked = test_client.delete(f"/api/v1/auth/sessions/{sess_id}", headers=hdr)
    assert revoked.status_code == 200

    refresh = test_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": admin["tokens"]["refresh_token"]},
    )
    assert refresh.status_code == 401

    logs_res = test_client.get("/api/v1/admin/audit-logs", headers=hdr)
    assert logs_res.status_code == 200
    actions = [entry["action"] for entry in logs_res.json()]
    assert "auth.register" in actions
    assert "auth.login" in actions
    assert "session.revoked" in actions

    raw_details = str([e.details for e in AuditRepository(db_session).list_entries()])
    assert "Str0ng!Pass123" not in raw_details
    assert "BadPassword!123" not in raw_details
