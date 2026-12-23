import logging

from app.core.logging import REDACTED, SecretRedactingFilter, redact_value
from app.main import create_app
from fastapi.testclient import TestClient


def test_health_endpoint_returns_service_status() -> None:
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "CYBER//LAB"
    assert body["status"] in {"healthy", "degraded"}
    assert "rust_engine" in body["dependencies"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "X-Request-ID" in response.headers


def test_ready_endpoint() -> None:
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"


def test_secret_redaction_filter() -> None:
    assert redact_value("password", "super-secret") == REDACTED
    assert redact_value("authorization", "Bearer abc") == REDACTED
    assert redact_value("username", "analyst") == "analyst"

    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="login",
        args=(),
        exc_info=None,
    )
    record.password = "plain-text-password"
    record.extra_data = {"api_key": "12345", "action": "login"}

    filt = SecretRedactingFilter()
    assert filt.filter(record) is True
    assert record.password == REDACTED
    assert record.extra_data["api_key"] == REDACTED
    assert record.extra_data["action"] == "login"
