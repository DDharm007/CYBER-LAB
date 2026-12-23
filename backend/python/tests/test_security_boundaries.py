from fastapi.testclient import TestClient


def _register_user(client: TestClient, email: str, username: str) -> tuple[str, dict[str, str]]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "username": username,
            "password": "Str0ng!Pass123",
        },
    )
    assert res.status_code == 201
    data = res.json()
    return data["user"]["id"], {"Authorization": f"Bearer {data['tokens']['access_token']}"}


def test_unauthenticated_requests_rejected_across_platform(test_client: TestClient) -> None:
    protected_gets = [
        "/api/v1/dashboard/overview",
        "/api/v1/dashboard/tool-status",
        "/api/v1/tools/network-scanner/scans",
        "/api/v1/tools/phishing-detector/history",
        "/api/v1/tools/log-analyzer/history",
        "/api/v1/tools/file-integrity/baselines",
        "/api/v1/tools/siem/events",
        "/api/v1/tools/brute-force/history",
        "/api/v1/tools/vulnerabilities/findings",
        "/api/v1/tools/port-scanner/jobs",
        "/api/v1/tools/incidents",
        "/api/v1/platform/findings",
        "/api/v1/reports",
    ]
    for path in protected_gets:
        res = test_client.get(path)
        assert res.status_code == 401, f"Expected 401 for GET {path}, got {res.status_code}"

    pw_res = test_client.post(
        "/api/v1/tools/password-analyzer/analyze",
        json={"password": "TestPassword!23"},
    )
    assert pw_res.status_code == 401


def test_viewer_rbac_blocks_write_and_execute_operations(test_client: TestClient) -> None:
    # First registered user becomes admin
    _, admin_hdr = _register_user(test_client, "admin_b@cyberlab.example", "admin_b")
    viewer_id, viewer_hdr = _register_user(test_client, "viewer_b@cyberlab.example", "viewer_b")

    demote = test_client.patch(
        f"/api/v1/admin/users/{viewer_id}/role",
        json={"role": "viewer"},
        headers=admin_hdr,
    )
    assert demote.status_code == 200
    assert demote.json()["role"] == "viewer"

    forbidden_posts = [
        (
            "/api/v1/tools/network-scanner/scan",
            {"target": "127.0.0.1", "ports": "80", "authorization_confirmed": True},
        ),
        (
            "/api/v1/tools/port-scanner/jobs",
            {"target": "127.0.0.1", "ports": "80", "authorization_confirmed": True},
        ),
        (
            "/api/v1/tools/file-integrity/baselines",
            {"baseline_name": "rb-test", "directory_path": "/tmp/nonexistent"},
        ),
        (
            "/api/v1/tools/siem/events",
            {
                "source_tool": "manual",
                "event_type": "test_event",
                "severity": "info",
                "message": "rbac test",
            },
        ),
        (
            "/api/v1/tools/incidents",
            {"title": "Unauthorized incident", "severity": "low", "category": "general"},
        ),
        (
            "/api/v1/reports/generate",
            {"title": "Unauthorized Report", "report_type": "executive", "format": "json"},
        ),
    ]
    for path, body in forbidden_posts:
        res = test_client.post(path, json=body, headers=viewer_hdr)
        assert res.status_code == 403, f"Expected 403 for POST {path}, got {res.status_code}"

    # Viewer can still read safe resources
    assert test_client.get("/api/v1/dashboard/overview", headers=viewer_hdr).status_code == 200
    assert test_client.get("/api/v1/reports", headers=viewer_hdr).status_code == 200


def test_sqli_query_parameters_are_parameterized_and_safe(test_client: TestClient) -> None:
    _, hdr = _register_user(test_client, "sqli@cyberlab.example", "sqli_tester")
    payload = "' OR '1'='1; DROP TABLE security_events; --"

    assert (
        test_client.get(
            "/api/v1/platform/findings",
            params={"tool": payload, "severity": payload},
            headers=hdr,
        ).status_code
        == 200
    )
    assert (
        test_client.get(
            "/api/v1/tools/siem/events",
            params={"source_tool": payload, "search": payload},
            headers=hdr,
        ).status_code
        == 200
    )
    assert (
        test_client.get(
            "/api/v1/tools/incidents",
            params={"status": payload},
            headers=hdr,
        ).status_code
        == 200
    )


def test_ssrf_and_path_traversal_boundaries(test_client: TestClient) -> None:
    _, hdr = _register_user(test_client, "ssrf@cyberlab.example", "ssrf_tester")

    # Phishing detector must flag cloud metadata & private IP indicators without fetching them
    meta_res = test_client.post(
        "/api/v1/tools/phishing-detector/analyze-url",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
        headers=hdr,
    )
    assert meta_res.status_code == 200
    body = meta_res.json()
    assert body["risk_score"] > 0
    assert any(
        "metadata" in str(ind).lower() or "ip" in str(ind).lower() or "ssrf" in str(ind).lower()
        for ind in body.get("indicators", [])
    )

    # Path traversal in FIM directory must be rejected
    trav_res = test_client.post(
        "/api/v1/tools/file-integrity/baselines",
        json={"baseline_name": "trav-test", "directory_path": "../../etc"},
        headers=hdr,
    )
    assert trav_res.status_code in (400, 403, 422)
