import socket
import threading

from app.engines.python_port_scanner import PortScanJobManager
from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "pscan@cyberlab.example",
            "username": "pscan_op",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_python_port_scanner_banner_and_export(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def respond_banner() -> None:
        try:
            conn, _ = srv.accept()
            conn.sendall(b"SSH-2.0-TestBanner\r\n")
            conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=respond_banner, daemon=True)
    thread.start()

    try:
        res = test_client.post(
            "/api/v1/tools/port-scanner/jobs",
            json={
                "host": "127.0.0.1",
                "ports": str(port),
                "concurrency": 10,
                "timeout_ms": 800,
                "rate_delay_ms": 0,
                "grab_banner": True,
                "authorization_confirmed": True,
            },
            headers=hdr,
        )
        assert res.status_code == 201
        data = res.json()
        assert data["status"] == "completed"
        assert data["open_count"] == 1
        assert "SSH-2.0-TestBanner" in (data["results"][0]["banner"] or "")
        job_id = data["id"]

        csv_exp = test_client.get(
            f"/api/v1/tools/port-scanner/jobs/{job_id}/export?format=csv",
            headers=hdr,
        )
        assert csv_exp.status_code == 200
        assert "host,port,protocol,state,service,banner" in csv_exp.text
    finally:
        srv.close()


def test_port_scan_job_manager_cancellation() -> None:
    mgr = PortScanJobManager()
    job = mgr.create_job(target="127.0.0.1", ports=[80, 443, 8080])
    cancelled = mgr.cancel_job(job.id)
    assert cancelled is not None
    assert cancelled.status == "cancelled"
    assert cancelled.cancel_event.is_set() is True
