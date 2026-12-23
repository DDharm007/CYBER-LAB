from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "siem@cyberlab.example",
            "username": "siem_op",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_siem_event_ingestion_filtering_and_metrics(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    one = test_client.post(
        "/api/v1/tools/siem/events",
        json={
            "source_tool": "log-analyzer",
            "event_type": "auth.failed",
            "severity": "medium",
            "message": "SSH login failure for root",
            "source_ip": "10.1.1.5",
        },
        headers=hdr,
    )
    assert one.status_code == 201

    batch = test_client.post(
        "/api/v1/tools/siem/events/batch",
        json={
            "events": [
                {
                    "source_tool": "phishing-detector",
                    "event_type": "phishing.url_detected",
                    "severity": "high",
                    "message": "Brand spoof URL detected",
                },
                {
                    "source_tool": "network-scanner",
                    "event_type": "scan.completed",
                    "severity": "info",
                    "message": "Authorized scan finished",
                },
            ]
        },
        headers=hdr,
    )
    assert batch.status_code == 201
    assert len(batch.json()) == 2

    filtered = test_client.get(
        "/api/v1/tools/siem/events?severity=high&search=spoof",
        headers=hdr,
    )
    assert filtered.status_code == 200
    assert len(filtered.json()) == 1

    metrics = test_client.get("/api/v1/tools/siem/metrics", headers=hdr)
    assert metrics.status_code == 200
    assert metrics.json()["total_events"] == 3
    assert metrics.json()["source_counts"]["log-analyzer"] == 1
