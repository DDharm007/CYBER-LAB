from pathlib import Path

from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "pipe@cyberlab.example",
            "username": "pipe_admin",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_tools_automatically_feed_siem_correlation(
    test_client: TestClient,
    tmp_path: Path,
) -> None:
    hdr = _auth_hdr(test_client)

    # Trigger 2 high-risk phishing checks -> SIEM-003 campaign alert automatically
    for i in range(2):
        res = test_client.post(
            "/api/v1/tools/phishing-detector/analyze-url",
            json={"url": f"http://paypa1.login.verify{i}.evil.xyz/account"},
            headers=hdr,
        )
        assert res.status_code == 200

    # Trigger FIM drift -> SIEM-004 alert automatically
    folder = tmp_path / "watched"
    folder.mkdir()
    target_file = folder / "policy.conf"
    target_file.write_text("strict=1\n", encoding="utf-8")
    test_client.post(
        "/api/v1/tools/file-integrity/baselines",
        json={"baseline_name": "pipe-fim", "directory_path": str(folder)},
        headers=hdr,
    )
    target_file.write_text("strict=0\n", encoding="utf-8")
    test_client.post(
        "/api/v1/tools/file-integrity/baselines/pipe-fim/verify",
        json={"directory_path": str(folder)},
        headers=hdr,
    )

    alerts = test_client.get("/api/v1/tools/siem/alerts", headers=hdr).json()
    rule_ids = {a["rule_id"] for a in alerts}
    assert "SIEM-003" in rule_ids
    assert "SIEM-004" in rule_ids

    unified = test_client.get("/api/v1/platform/findings", headers=hdr)
    assert unified.status_code == 200
    assert len(unified.json()) >= 2

    activity = test_client.get("/api/v1/platform/activity", headers=hdr)
    assert activity.status_code == 200
    assert len(activity.json()) >= 2

    # Escalate first SIEM alert straight into Incident Response
    alert_id = alerts[0]["id"]
    esc = test_client.post(f"/api/v1/tools/siem/alerts/{alert_id}/escalate", headers=hdr)
    assert esc.status_code == 201
    assert esc.json()["incident_key"].startswith("INC-")
    assert esc.json()["alert_status"] == "investigating"

    detail = test_client.get(
        f"/api/v1/tools/incidents/{esc.json()['incident_id']}",
        headers=hdr,
    )
    assert detail.status_code == 200
    assert len(detail.json()["evidence"]) == 1
