import io

from app.core.config import get_settings
from app.engines.log_analyzer import analyze_log_lines
from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "logs@cyberlab.example",
            "username": "logs_op",
            "password": "Str0ng!Pass123",
        },
    )
    assert res.status_code == 201
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_log_analyzer_formats_and_streaming_5000_lines() -> None:
    nginx = [
        (
            '10.0.0.5 - - [23/Dec/2026:10:00:01 +0000] '
            '"GET /login?q=1%20UNION%20SELECT HTTP/1.1" 200 123'
        ),
        '10.0.0.5 - - [23/Dec/2026:10:01:02 +0000] "GET /../../etc/passwd HTTP/1.1" 404 99',
    ]
    n_res = analyze_log_lines(nginx)
    assert n_res["detected_format"] == "nginx_combined"
    assert n_res["suspicious_events"] >= 2

    syslog = [
        "Dec 23 10:00:01 web01 sshd[1234]: Failed password for root from 192.168.1.99 port 22 ssh2",
    ]
    s_res = analyze_log_lines(syslog)
    assert s_res["detected_format"] == "syslog"
    assert s_res["failed_logins"] == 1

    jsonl = [
        '{"timestamp":"2026-12-23T10:00:00","ip":"192.168.1.10","message":"login failed"}',
    ]
    j_res = analyze_log_lines(jsonl)
    assert j_res["detected_format"] == "jsonl"
    assert j_res["failed_logins"] == 1

    # Streaming 5,500 lines
    big_stream = (
        f"Dec 23 10:00:{i % 60:02d} srv sshd[1]: Accepted publickey for ops from 10.0.0.1\n"
        for i in range(5500)
    )
    b_res = analyze_log_lines(big_stream)
    assert b_res["parsed_lines"] == 5500


def test_log_upload_export_and_size_limit(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)
    content = (
        "Dec 23 11:00:00 srv sshd[10]: Failed password for invalid user admin from 10.0.0.7\n"
        '10.0.0.8 - - [23/Dec/2026:11:01:00 +0000] "GET /../../etc/passwd HTTP/1.1" 403 10\n'
    )
    res = test_client.post(
        "/api/v1/tools/log-analyzer/analyze",
        files={"file": ("auth.log", io.BytesIO(content.encode()), "text/plain")},
        headers=hdr,
    )
    assert res.status_code == 201
    analysis_id = res.json()["id"]
    assert res.json()["failed_logins"] == 1

    exp_csv = test_client.get(
        f"/api/v1/tools/log-analyzer/analyses/{analysis_id}/export?format=csv",
        headers=hdr,
    )
    assert exp_csv.status_code == 200
    assert "line_number,timestamp,rule_id,severity" in exp_csv.text

    # Oversized upload rejected with 413
    too_big = b"x" * (get_settings().max_upload_bytes + 64)
    big_res = test_client.post(
        "/api/v1/tools/log-analyzer/analyze",
        files={"file": ("big.log", io.BytesIO(too_big), "text/plain")},
        headers=hdr,
    )
    assert big_res.status_code == 413
