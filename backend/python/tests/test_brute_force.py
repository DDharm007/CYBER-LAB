from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "bf@cyberlab.example",
            "username": "bf_op",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_brute_force_spray_distributed_and_false_positive(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)
    logs = "\n".join(
        [
            "Dec 23 12:00:01 h sshd[1]: Failed password for admin from 10.2.2.2 port 22 ssh2",
            "Dec 23 12:00:10 h sshd[1]: Failed password for alice from 10.2.2.2 port 22 ssh2",
            "Dec 23 12:00:20 h sshd[1]: Failed password for bob from 10.2.2.2 port 22 ssh2",
            "Dec 23 12:00:30 h sshd[1]: Failed password for carol from 10.2.2.2 port 22 ssh2",
            "Dec 23 12:00:40 h sshd[1]: Failed password for dave from 10.2.2.2 port 22 ssh2",
            # Distributed attacks on 'root'
            "Dec 23 12:01:01 h sshd[2]: Failed password for root from 10.3.3.1 port 22 ssh2",
            "Dec 23 12:01:02 h sshd[2]: Failed password for root from 10.3.3.2 port 22 ssh2",
            "Dec 23 12:01:03 h sshd[2]: Failed password for root from 10.3.3.3 port 22 ssh2",
            "Dec 23 12:01:04 h sshd[2]: Failed password for root from 10.3.3.4 port 22 ssh2",
            "Dec 23 12:01:05 h sshd[2]: Failed password for root from 10.3.3.5 port 22 ssh2",
            # Ignored IP
            "Dec 23 12:01:10 h sshd[3]: Failed password for root from 127.0.0.1 port 22 ssh2",
        ]
    )

    res = test_client.post(
        "/api/v1/tools/brute-force/analyze",
        json={
            "raw_logs": logs,
            "window_seconds": 300,
            "ip_threshold": 5,
            "spray_threshold": 4,
            "account_threshold": 5,
            "ignore_ips": ["127.0.0.1"],
        },
        headers=hdr,
    )
    assert res.status_code == 201
    data = res.json()
    assert data["suppressed_failures"] == 1
    patterns = {d["pattern"] for d in data["detections"]}
    assert "credential_brute_force" in patterns
    assert "password_spraying" in patterns
    assert "distributed_account_targeting" in patterns

    threat_id = data["detections"][0]["threat_id"]
    fp = test_client.patch(
        f"/api/v1/tools/brute-force/alerts/{threat_id}/false-positive",
        headers=hdr,
    )
    assert fp.status_code == 200
    assert fp.json()["status"] == "false_positive"
