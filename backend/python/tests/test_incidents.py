from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "inc@cyberlab.example",
            "username": "inc_lead",
            "password": "Str0ng!Pass123",
        },
    )
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_incident_lifecycle_create_list_update(test_client: TestClient) -> None:
    hdr = _auth_hdr(test_client)

    created = test_client.post(
        "/api/v1/tools/incidents",
        json={
            "title": "Suspicious SSH Brute-Force Activity",
            "description": "Investigating repeated root logins.",
            "severity": "high",
            "category": "unauthorized_access",
        },
        headers=hdr,
    )
    assert created.status_code == 201
    inc = created.json()
    assert inc["incident_key"].startswith("INC-")
    assert len(inc["containment_checklist"]) == 3
    assert len(inc["timeline"]) == 1

    listed = test_client.get("/api/v1/tools/incidents?severity=high", headers=hdr)
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    upd = test_client.patch(
        f"/api/v1/tools/incidents/{inc['id']}",
        json={"status": "contained", "severity": "critical"},
        headers=hdr,
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "contained"
    assert upd.json()["severity"] == "critical"
    assert len(upd.json()["timeline"]) == 2

    ev = test_client.post(
        f"/api/v1/tools/incidents/{inc['id']}/evidence",
        json={
            "evidence_type": "log_excerpt",
            "title": "sshd auth snippet",
            "content": "Failed password for root from 10.2.2.2",
        },
        headers=hdr,
    )
    assert ev.status_code == 201
    assert len(ev.json()["sha256_hash"]) == 64

    note = test_client.post(
        f"/api/v1/tools/incidents/{inc['id']}/notes",
        json={"note": "Blocked source IP at perimeter firewall."},
        headers=hdr,
    )
    assert note.status_code == 200
    assert len(note.json()["timeline"]) == 4

    md = test_client.get(
        f"/api/v1/tools/incidents/{inc['id']}/report?format=markdown",
        headers=hdr,
    )
    assert md.status_code == 200
    assert inc["incident_key"] in md.text
    assert "sshd auth snippet" in md.text
