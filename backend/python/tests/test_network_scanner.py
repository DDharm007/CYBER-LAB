import socket

from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "scanner@cyberlab.example",
            "username": "scanner_op",
            "password": "Str0ng!Pass123",
        },
    )
    assert res.status_code == 201
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_network_scan_detects_real_local_listener_and_exports(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(4)
        open_port = sock.getsockname()[1]

        res = test_client.post(
            "/api/v1/tools/network-scanner/scan",
            json={
                "target": "127.0.0.1",
                "ports": str(open_port),
                "timeout_ms": 500,
                "concurrency": 4,
                "authorization_confirmed": True,
            },
            headers=hdr,
        )
        assert res.status_code == 201
        data = res.json()
        assert data["open_count"] == 1
        assert data["results"][0]["state"] == "open"
        assert data["results"][0]["port"] == open_port
        scan_id = data["id"]

    history = test_client.get("/api/v1/tools/network-scanner/scans", headers=hdr)
    assert history.status_code == 200
    assert any(item["id"] == scan_id for item in history.json())

    detail = test_client.get(f"/api/v1/tools/network-scanner/scans/{scan_id}", headers=hdr)
    assert detail.status_code == 200
    assert detail.json()["id"] == scan_id

    json_exp = test_client.get(
        f"/api/v1/tools/network-scanner/scans/{scan_id}/export?format=json",
        headers=hdr,
    )
    assert json_exp.status_code == 200
    assert "application/json" in json_exp.headers["content-type"]

    csv_exp = test_client.get(
        f"/api/v1/tools/network-scanner/scans/{scan_id}/export?format=csv",
        headers=hdr,
    )
    assert csv_exp.status_code == 200
    assert "host,port,protocol,state" in csv_exp.text


def test_network_scan_blocks_unauthorized_and_public_targets(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    unconfirmed = test_client.post(
        "/api/v1/tools/network-scanner/scan",
        json={"target": "127.0.0.1", "ports": "80", "authorization_confirmed": False},
        headers=hdr,
    )
    assert unconfirmed.status_code == 400

    public_ip = test_client.post(
        "/api/v1/tools/network-scanner/scan",
        json={"target": "1.1.1.1", "ports": "80", "authorization_confirmed": True},
        headers=hdr,
    )
    assert public_ip.status_code == 400
    assert public_ip.json()["error"]["code"] == "OUTSIDE_ALLOWLIST"
