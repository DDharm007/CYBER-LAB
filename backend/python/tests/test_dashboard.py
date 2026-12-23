from app.repositories.incident_repository import IncidentRepository
from app.repositories.scan_repository import ScanRepository
from app.repositories.siem_repository import SiemRepository
from fastapi.testclient import TestClient


def _auth_header(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "dash@cyberlab.example",
            "username": "dash_admin",
            "password": "Str0ng!Pass123",
        },
    )
    assert res.status_code == 201
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_dashboard_overview_returns_truthful_zeros_on_empty_db(test_client: TestClient) -> None:
    assert test_client.get("/api/v1/dashboard/overview").status_code == 401

    hdr = _auth_header(test_client)
    res = test_client.get("/api/v1/dashboard/overview", headers=hdr)
    assert res.status_code == 200
    body = res.json()
    assert body["metrics"] == {
        "total_scans": 0,
        "open_threats": 0,
        "vulnerability_findings": 0,
        "active_incidents": 0,
        "total_events": 0,
        "integrity_baselines": 0,
    }
    assert body["recent_scans"] == []
    assert body["recent_events"] == []
    assert body["active_incidents"] == []


def test_dashboard_overview_reflects_real_database_records(
    test_client: TestClient,
    db_session,
) -> None:
    hdr = _auth_header(test_client)

    ScanRepository(db_session).create_session(
        tool_name="network-scanner",
        created_by_id=None,
        authorization_confirmed=True,
        status="completed",
    )
    siem = SiemRepository(db_session)
    ev = siem.record_event(
        source_tool="log-analyzer",
        event_type="auth.failed",
        severity="high",
        message="Repeated failed login",
        source_ip="192.168.1.40",
    )
    siem.record_threat(
        rule_id="BF-1",
        title="Possible brute force",
        severity="high",
        source_tool="brute-force",
        source_event_id=ev.id,
    )
    IncidentRepository(db_session).create_incident(title="Investigate SSH alerts", severity="high")

    res = test_client.get("/api/v1/dashboard/overview", headers=hdr)
    assert res.status_code == 200
    metrics = res.json()["metrics"]
    assert metrics["total_scans"] == 1
    assert metrics["open_threats"] == 1
    assert metrics["total_events"] == 1
    assert metrics["active_incidents"] == 1
    assert len(res.json()["recent_scans"]) == 1
    assert len(res.json()["recent_events"]) == 1
    assert len(res.json()["active_incidents"]) == 1

    analytics = test_client.get("/api/v1/dashboard/analytics", headers=hdr)
    assert analytics.status_code == 200
    buckets = {b["severity"]: b["count"] for b in analytics.json()["severity_breakdown"]}
    assert buckets["high"] == 2
    assert analytics.json()["scan_volume_by_tool"] == [
        {"tool_name": "network-scanner", "count": 1}
    ]

    status_res = test_client.get("/api/v1/dashboard/tool-status", headers=hdr)
    assert status_res.status_code == 200
    assert status_res.json()["database_status"] == "online"
    assert len(status_res.json()["tools"]) == 10
