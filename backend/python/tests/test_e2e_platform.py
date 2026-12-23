"""End-to-end validation covering Auth, Dashboard, all 10 tools, SIEM, and Reporting."""

import socket
from pathlib import Path

from app.models.scans import ScanResult, ScanSession
from app.models.siem import SecurityEvent
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session


def test_full_platform_e2e_lifecycle(
    test_client: TestClient,
    db_session: Session,
    tmp_path: Path,
) -> None:
    # 0. Register primary operator (first user becomes admin)
    reg = test_client.post(
        "/api/v1/auth/register",
        json={
            "email": "e2e_ops@cyberlab.example",
            "username": "e2e_admin",
            "password": "Str0ng!Pass123",
        },
    )
    assert reg.status_code == 201
    hdr = {"Authorization": f"Bearer {reg.json()['tokens']['access_token']}"}

    # Dashboard baseline & 10-tool status grid
    overview = test_client.get("/api/v1/dashboard/overview", headers=hdr)
    assert overview.status_code == 200
    tool_status = test_client.get("/api/v1/dashboard/tool-status", headers=hdr)
    assert tool_status.status_code == 200
    assert len(tool_status.json()["tools"]) == 10

    # Bind a real ephemeral localhost TCP listener for Tool 01 & Tool 09
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    try:
        # Tool 01 — Network Scanner
        scan_res = test_client.post(
            "/api/v1/tools/network-scanner/scan",
            json={
                "target": "127.0.0.1",
                "ports": str(port),
                "authorization_confirmed": True,
            },
            headers=hdr,
        )
        assert scan_res.status_code == 201
        scan_id = scan_res.json()["id"]
        assert any(
            r["port"] == port and r["state"] == "open"
            for r in scan_res.json()["results"]
        )
        assert (
            test_client.get(
                f"/api/v1/tools/network-scanner/scans/{scan_id}/export?format=json",
                headers=hdr,
            ).status_code
            == 200
        )

        # Tool 02 — Password Analyzer (in-memory only, zero DB persistence)
        secret_sample = "Sup3r!Secret#E2E#Probe"
        pw_res = test_client.post(
            "/api/v1/tools/password-analyzer/analyze",
            json={"password": secret_sample},
            headers=hdr,
        )
        assert pw_res.status_code == 200
        assert pw_res.headers["cache-control"] == "no-store"
        assert pw_res.json()["entropy_bits"] > 50

        gen_pw = test_client.post(
            "/api/v1/tools/password-analyzer/generate",
            json={"length": 20},
            headers=hdr,
        )
        assert gen_pw.status_code == 200

        # Ensure raw password never leaked into scan sessions/results/SIEM events
        for sess in db_session.scalars(select(ScanSession)).all():
            assert secret_sample not in str(sess.config)
            assert secret_sample not in str(sess.summary)
        for ev in db_session.scalars(select(SecurityEvent)).all():
            assert secret_sample not in ev.message
        for sr in db_session.scalars(select(ScanResult)).all():
            assert secret_sample not in str(sr.details)

        # Tool 03 — Phishing Detector (URL + Email)
        phish_url = test_client.post(
            "/api/v1/tools/phishing-detector/analyze-url",
            json={"url": "http://paypa1.login.verify.evil.xyz/signin"},
            headers=hdr,
        )
        assert phish_url.status_code == 200
        assert phish_url.json()["risk_score"] > 0

        phish_email = test_client.post(
            "/api/v1/tools/phishing-detector/analyze-email",
            json={
                "raw_headers": "From: security@paypa1-alerts.xyz\nReply-To: attacker@evil.xyz",
                "subject": "Urgent: verify your account immediately",
                "body": "Click http://192.0.2.1/login to avoid suspension.",
            },
            headers=hdr,
        )
        assert phish_email.status_code == 200

        # Tool 04 — Log Analyzer
        sample_log = (
            "Dec 23 10:00:01 web01 sshd[100]: Failed password for invalid user admin "
            "from 198.51.100.10 port 51234 ssh2\n"
            '198.51.100.10 - - [23/Dec/2026:10:00:02 +0000] "GET /?q=UNION%20SELECT HTTP/1.1" 403 9'
        )
        log_res = test_client.post(
            "/api/v1/tools/log-analyzer/analyze",
            data={"raw_text": sample_log, "label": "e2e-logs"},
            headers=hdr,
        )
        assert log_res.status_code == 201
        assert log_res.json()["detected_format"]
        assert len(log_res.json()["findings"]) >= 1

        # Tool 05 — File Integrity Monitor (baseline + drift -> SIEM-004)
        fim_dir = tmp_path / "fim_e2e"
        fim_dir.mkdir()
        target_file = fim_dir / "sshd_config"
        target_file.write_text("PermitRootLogin no\n", encoding="utf-8")

        base_res = test_client.post(
            "/api/v1/tools/file-integrity/baselines",
            json={"baseline_name": "e2e-fim", "directory_path": str(fim_dir)},
            headers=hdr,
        )
        assert base_res.status_code == 201

        target_file.write_text("PermitRootLogin yes\n", encoding="utf-8")
        verify_res = test_client.post(
            "/api/v1/tools/file-integrity/baselines/e2e-fim/verify",
            json={"directory_path": str(fim_dir)},
            headers=hdr,
        )
        assert verify_res.status_code == 200
        assert verify_res.json()["modified_count"] == 1

        # Tool 06 — Mini SIEM (confirm real cross-tool alerts exist)
        siem_alerts = test_client.get("/api/v1/tools/siem/alerts", headers=hdr)
        assert siem_alerts.status_code == 200
        alerts_list = siem_alerts.json()
        assert any(a["rule_id"] == "SIEM-004" for a in alerts_list)

        # Tool 07 — Brute-Force Detector
        bf_lines = "\n".join(
            f"Dec 23 11:00:0{i} host sshd[10]: Failed password for root "
            f"from 203.0.113.55 port 5000{i} ssh2"
            for i in range(6)
        )
        bf_res = test_client.post(
            "/api/v1/tools/brute-force/analyze",
            json={"raw_logs": bf_lines, "ip_threshold": 5, "window_seconds": 300},
            headers=hdr,
        )
        assert bf_res.status_code == 201
        assert len(bf_res.json()["detections"]) >= 1

        # Tool 08 — Vulnerability Assessment
        vuln_res = test_client.post(
            "/api/v1/tools/vulnerabilities/assess",
            json={
                "assets": [
                    {
                        "asset": "edge-gw-01",
                        "component": "openssh",
                        "version": "8.9p1",
                        "source": "inventory",
                    }
                ],
                "use_nvd": False,
                "label": "e2e-vuln",
            },
            headers=hdr,
        )
        assert vuln_res.status_code == 201
        assert vuln_res.json()["finding_count"] >= 1

        # Tool 09 — Python Port Scanner
        ps_res = test_client.post(
            "/api/v1/tools/port-scanner/jobs",
            json={
                "host": "127.0.0.1",
                "ports": str(port),
                "concurrency": 10,
                "timeout_ms": 500,
                "authorization_confirmed": True,
            },
            headers=hdr,
        )
        assert ps_res.status_code == 201
        assert any(
            r["port"] == port and r["state"] == "open"
            for r in ps_res.json()["results"]
        )

        # Tool 10 — Incident Response (escalate SIEM alert + note + checklist + export)
        esc_res = test_client.post(
            f"/api/v1/tools/siem/alerts/{alerts_list[0]['id']}/escalate",
            headers=hdr,
        )
        assert esc_res.status_code == 201
        incident_id = esc_res.json()["incident_id"]

        note_res = test_client.post(
            f"/api/v1/tools/incidents/{incident_id}/notes",
            json={"note": "Confirmed unauthorized config drift during E2E verification."},
            headers=hdr,
        )
        assert note_res.status_code == 200
        assert len(note_res.json()["evidence"]) == 1

        inc_report = test_client.get(
            f"/api/v1/tools/incidents/{incident_id}/report?format=markdown",
            headers=hdr,
        )
        assert inc_report.status_code == 200
        assert "INC-" in inc_report.text

        # Cross-tool unified feeds & Executive Reporting (PDF, JSON, CSV)
        findings = test_client.get("/api/v1/platform/findings", headers=hdr)
        assert findings.status_code == 200
        assert len(findings.json()) >= 2

        activity = test_client.get("/api/v1/platform/activity", headers=hdr)
        assert activity.status_code == 200
        assert len(activity.json()) >= 5

        rep_gen = test_client.post(
            "/api/v1/reports/generate",
            json={
                "title": "CYBERLAB E2E Release Verification",
                "report_type": "executive",
                "format": "pdf",
            },
            headers=hdr,
        )
        assert rep_gen.status_code == 201
        rep_id = rep_gen.json()["id"]

        pdf_dl = test_client.get(
            f"/api/v1/reports/{rep_id}/download?format=pdf", headers=hdr
        )
        assert pdf_dl.status_code == 200
        assert pdf_dl.content.startswith(b"%PDF-1.4")
        assert b"%%EOF" in pdf_dl.content

        json_dl = test_client.get(
            f"/api/v1/reports/{rep_id}/download?format=json", headers=hdr
        )
        assert json_dl.status_code == 200
        assert json_dl.json()["summary"]["total_incidents"] >= 1

        csv_dl = test_client.get(
            f"/api/v1/reports/{rep_id}/download?format=csv", headers=hdr
        )
        assert csv_dl.status_code == 200
        assert "kind,id,severity,status" in csv_dl.text
    finally:
        listener.close()
