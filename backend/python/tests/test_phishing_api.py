from app.repositories.siem_repository import SiemRepository
from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "phish@cyberlab.example",
            "username": "phish_op",
            "password": "Str0ng!Pass123",
        },
    )
    assert res.status_code == 201
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_phishing_url_and_email_endpoints_emit_siem_event(
    test_client: TestClient,
    db_session,
) -> None:
    hdr = _auth_hdr(test_client)

    url_res = test_client.post(
        "/api/v1/tools/phishing-detector/analyze-url",
        json={
            "url": "http://paypa1.verify.account.evil.xyz/login",
            "inspect_redirects": False,
        },
        headers=hdr,
    )
    assert url_res.status_code == 200
    assert url_res.json()["risk_level"] in {"high", "critical"}

    headers = (
        "From: Security Team <alert@trusted.example>\n"
        "Reply-To: attacker@evil.xyz\n"
        "Authentication-Results: mx.local; spf=fail; dkim=fail; dmarc=fail\n"
    )
    email_res = test_client.post(
        "/api/v1/tools/phishing-detector/analyze-email",
        json={
            "raw_headers": headers,
            "subject": "URGENT: Action Required within 24 hours",
            "body": "Verify your account now at http://microsoft-secure.login.evil.xyz/confirm",
            "attachments": ["invoice.pdf.exe"],
        },
        headers=hdr,
    )
    assert email_res.status_code == 200
    data = email_res.json()
    assert data["risk_level"] == "critical"
    codes = {i["code"] for i in data["indicators"]}
    assert "REPLY_TO_MISMATCH" in codes
    assert "DOUBLE_EXTENSION_ATTACHMENT" in codes

    history = test_client.get("/api/v1/tools/phishing-detector/history", headers=hdr)
    assert history.status_code == 200
    assert len(history.json()) == 2

    events = SiemRepository(db_session).list_events()
    assert len(events) == 2
