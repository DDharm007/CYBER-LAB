from pathlib import Path

from app.repositories.siem_repository import SiemRepository
from fastapi.testclient import TestClient


def _auth_hdr(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": "fim@cyberlab.example",
            "username": "fim_op",
            "password": "Str0ng!Pass123",
        },
    )
    assert res.status_code == 201
    return {"Authorization": f"Bearer {res.json()['tokens']['access_token']}"}


def test_fim_baseline_verify_drift_and_traversal(
    test_client: TestClient,
    tmp_path: Path,
    db_session,
) -> None:
    hdr = _auth_hdr(test_client)
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "config.ini").write_text("mode=strict\n", encoding="utf-8")
    (monitored / "remove_me.txt").write_text("old\n", encoding="utf-8")

    bad_path = test_client.post(
        "/api/v1/tools/file-integrity/baselines",
        json={"baseline_name": "evil", "directory_path": "../secret"},
        headers=hdr,
    )
    assert bad_path.status_code == 400
    assert bad_path.json()["error"]["code"] == "PATH_TRAVERSAL"

    created = test_client.post(
        "/api/v1/tools/file-integrity/baselines",
        json={"baseline_name": "app-cfg", "directory_path": str(monitored)},
        headers=hdr,
    )
    assert created.status_code == 201
    assert created.json()["file_count"] == 2

    clean_verify = test_client.post(
        "/api/v1/tools/file-integrity/baselines/app-cfg/verify",
        json={"directory_path": str(monitored)},
        headers=hdr,
    )
    assert clean_verify.status_code == 200
    assert clean_verify.json()["drift_count"] == 0

    # Introduce modify + delete + add drift
    (monitored / "config.ini").write_text("mode=permissive\n", encoding="utf-8")
    (monitored / "remove_me.txt").unlink()
    (monitored / "injected.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    drift = test_client.post(
        "/api/v1/tools/file-integrity/baselines/app-cfg/verify",
        json={"directory_path": str(monitored)},
        headers=hdr,
    )
    assert drift.status_code == 200
    body = drift.json()
    assert body["modified_count"] == 1
    assert body["deleted_count"] == 1
    assert body["added_count"] == 1

    hist = test_client.get(
        "/api/v1/tools/file-integrity/baselines/app-cfg/history",
        headers=hdr,
    )
    assert hist.status_code == 200
    assert len(hist.json()) == 3

    events = SiemRepository(db_session).list_events()
    assert any(e.event_type == "integrity.drift_detected" for e in events)
