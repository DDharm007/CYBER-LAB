from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "rep@cyberlab.example",
            "username": "rep_admin",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_generate_list_and_download_reports_all_formats(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    # Seed real data through actual tool endpoints (zero mocked findings)
    test_client.post(
        "/api/v1/tools/phishing-detector/analyze-url",
        json={"url": "http://paypa1.verify.account.evil.xyz/login"},
        headers=hdr,
    )
    test_client.post(
        "/api/v1/tools/incidents",
        json={
            "title": "Suspicious phishing activity investigation",
            "severity": "high",
            "category": "phishing",
        },
        headers=hdr,
    )

    gen = test_client.post(
        "/api/v1/reports/generate",
        json={
            "title": "Executive Security Summary",
            "report_type": "executive",
            "format": "pdf",
        },
        headers=hdr,
    )
    assert gen.status_code == 201
    report_id = gen.json()["id"]
    assert gen.json()["summary"]["total_incidents"] == 1

    listing = test_client.get("/api/v1/reports", headers=hdr)
    assert listing.status_code == 200
    assert any(r["id"] == report_id for r in listing.json())

    # PDF binary check
    pdf_res = test_client.get(f"/api/v1/reports/{report_id}/download?format=pdf", headers=hdr)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_res.content
    assert b"xref" in pdf_res.content

    # JSON export
    json_res = test_client.get(f"/api/v1/reports/{report_id}/download?format=json", headers=hdr)
    assert json_res.status_code == 200
    assert json_res.json()["summary"]["total_incidents"] == 1

    # CSV export
    csv_res = test_client.get(f"/api/v1/reports/{report_id}/download?format=csv", headers=hdr)
    assert csv_res.status_code == 200
    assert "kind,id,severity,status" in csv_res.text

    # Markdown export
    md_res = test_client.get(f"/api/v1/reports/{report_id}/download?format=markdown", headers=hdr)
    assert md_res.status_code == 200
    assert "# Executive Security Summary" in md_res.text

    # Missing report -> 404
    missing = test_client.get("/api/v1/reports/not-a-uuid/download", headers=hdr)
    assert missing.status_code == 404
