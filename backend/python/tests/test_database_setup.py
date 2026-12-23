from pathlib import Path

from app.database.session import check_db_connection, create_db_engine, init_db_engine
from app.main import create_app
from fastapi.testclient import TestClient
from sqlalchemy import text


def test_sqlite_engine_enables_foreign_keys(tmp_path: Path) -> None:
    db_file = tmp_path / "fk_test.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        with engine.connect() as conn:
            fk = conn.execute(text("PRAGMA foreign_keys")).scalar()
            assert fk == 1
    finally:
        engine.dispose()


def test_readiness_and_health_report_database_status(tmp_path: Path) -> None:
    db_file = tmp_path / "health_test.db"
    init_db_engine(f"sqlite:///{db_file.as_posix()}")
    db_info = check_db_connection()
    assert db_info["status"] == "online"
    assert db_info["dialect"] == "sqlite"

    client = TestClient(create_app())
    ready = client.get("/api/v1/ready")
    assert ready.status_code == 200
    assert ready.json()["database"]["status"] == "online"

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["dependencies"]["database"]["status"] == "online"
