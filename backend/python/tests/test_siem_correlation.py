from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "corr@cyberlab.example",
            "username": "corr_op",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_siem_all_five_correlation_rules_and_triage(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    # SIEM-001: 5 auth failures from same IP
    for i in range(5):
        test_client.post(
            "/api/v1/tools/siem/events",
            json={
                "source_tool": "log-analyzer",
                "event_type": "auth.failed",
                "severity": "medium",
                "message": f"Failed login #{i + 1}",
                "source_ip": "10.9.9.9",
            },
            headers=hdr,
        )

    # SIEM-002: critical event
    test_client.post(
        "/api/v1/tools/siem/events",
        json={
            "source_tool": "network-scanner",
            "event_type": "exposure.critical",
            "severity": "critical",
            "message": "Critical exposed service",
            "source_ip": "10.9.9.9",  # also triggers SIEM-005 cross-tool
        },
        headers=hdr,
    )

    # SIEM-003: 2 high phishing events
    for i in range(2):
        test_client.post(
            "/api/v1/tools/siem/events",
            json={
                "source_tool": "phishing-detector",
                "event_type": "phishing.url_detected",
                "severity": "high",
                "message": f"Phishing hit #{i + 1}",
            },
            headers=hdr,
        )

    # SIEM-004: integrity drift
    test_client.post(
        "/api/v1/tools/siem/events",
        json={
            "source_tool": "file-integrity",
            "event_type": "integrity.drift_detected",
            "severity": "high",
            "message": "Modified sshd_config",
        },
        headers=hdr,
    )

    alerts_res = test_client.get("/api/v1/tools/siem/alerts", headers=hdr)
    assert alerts_res.status_code == 200
    rule_ids = {a["rule_id"] for a in alerts_res.json()}
    assert {"SIEM-001", "SIEM-002", "SIEM-003", "SIEM-004", "SIEM-005"} <= rule_ids

    alert_id = alerts_res.json()[0]["id"]
    upd = test_client.patch(
        f"/api/v1/tools/siem/alerts/{alert_id}",
        json={"status": "acknowledged"},
        headers=hdr,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "acknowledged"

    rules = test_client.get("/api/v1/tools/siem/rules", headers=hdr)
    assert rules.status_code == 200
    assert len(rules.json()) == 5
