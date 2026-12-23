import pytest
from app.core.config import Settings, get_settings
from fastapi.testclient import TestClient


def test_security_headers_attached_to_responses(test_client: TestClient) -> None:
    res = test_client.get("/api/v1/health")
    assert res.status_code in (200, 503)
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in res.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
    assert "camera=()" in res.headers["permissions-policy"]


def test_no_store_headers_on_sensitive_endpoints(test_client: TestClient) -> None:
    reg = test_client.post(
        "/api/v1/auth/register",
        json={
            "email": "harden@cyberlab.example",
            "username": "harden_user",
            "password": "Str0ng!Pass123",
        },
    )
    assert reg.status_code == 201
    assert reg.headers["cache-control"] == "no-store"
    assert reg.headers["pragma"] == "no-cache"

    hdr = {"Authorization": f"Bearer {reg.json()['tokens']['access_token']}"}
    pw_res = test_client.post(
        "/api/v1/tools/password-analyzer/analyze",
        json={"password": "Sample!Password9"},
        headers=hdr,
    )
    assert pw_res.status_code == 200
    assert pw_res.headers["cache-control"] == "no-store"
    assert pw_res.headers["pragma"] == "no-cache"


def test_oversized_and_invalid_content_length_rejected(test_client: TestClient) -> None:
    max_bytes = get_settings().max_upload_bytes
    big_res = test_client.post(
        "/api/v1/auth/login",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(max_bytes + 1),
        },
    )
    assert big_res.status_code == 413
    assert big_res.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert big_res.headers["x-frame-options"] == "DENY"

    bad_res = test_client.post(
        "/api/v1/auth/login",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": "not-a-number",
        },
    )
    assert bad_res.status_code == 400
    assert bad_res.json()["error"]["code"] == "INVALID_CONTENT_LENGTH"


def test_production_rejects_weak_jwt_secret() -> None:
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(app_env="production", jwt_secret_key="changeme")

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(app_env="production", jwt_secret_key="short-secret")
