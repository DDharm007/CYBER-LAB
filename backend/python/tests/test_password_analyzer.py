from app.engines.password_analyzer import analyze_password, generate_secure_password
from app.models.auth import AuditLog
from app.models.scans import ScanSession
from fastapi.testclient import TestClient
from sqlalchemy import select


def test_common_leet_and_pattern_detection() -> None:
    common = analyze_password("password")
    assert common["strength"] == "very_weak"
    assert common["dictionary_match"] is True

    leet = analyze_password("P@ssw0rd!")
    assert leet["dictionary_match"] is True
    assert leet["score"] < 50

    walk = analyze_password("Qwerty12345!")
    assert any("keyboard" in w.lower() for w in walk["weaknesses"])

    strong = analyze_password(generate_secure_password(24, include_symbols=True))
    assert strong["strength"] == "very_strong"
    assert strong["score"] >= 85


def test_password_endpoint_never_stores_or_logs_secret(
    test_client: TestClient,
    db_session,
) -> None:
    reg = test_client.post(
        "/api/v1/auth/register",
        json={
            "email": "pwd@cyberlab.example",
            "username": "pwd_op",
            "password": "Str0ng!Pass123",
        },
    )
    hdr = {"Authorization": f"Bearer {reg.json()['tokens']['access_token']}"}
    secret_input = "Un1que#NeverStored99!"

    res = test_client.post(
        "/api/v1/tools/password-analyzer/analyze",
        json={"password": secret_input},
        headers=hdr,
    )
    assert res.status_code == 200
    assert secret_input not in res.text

    # Confirm zero scan sessions or audit log entries contain the submitted password
    assert db_session.scalars(select(ScanSession)).all() == []
    audits = str([a.details for a in db_session.scalars(select(AuditLog)).all()])
    assert secret_input not in audits

    gen = test_client.post(
        "/api/v1/tools/password-analyzer/generate",
        json={"length": 20, "include_symbols": True},
        headers=hdr,
    )
    assert gen.status_code == 200
    assert len(gen.json()["password"]) == 20
