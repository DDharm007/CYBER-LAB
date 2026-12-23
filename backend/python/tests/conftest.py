from pathlib import Path

import pytest
from app import models as _models  # noqa: F401
from app.core.rate_limit import auth_rate_limiter
from app.database.base import Base
from app.database.seed import seed_defaults
from app.database.session import get_db, get_session_factory, init_db_engine
from app.main import create_app
from fastapi.testclient import TestClient


@pytest.fixture()
def db_session(tmp_path: Path):
    db_file = tmp_path / "test_cyberlab.db"
    engine = init_db_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=engine)
    session_factory = get_session_factory()
    with session_factory() as session:
        seed_defaults(session)
        yield session
    engine.dispose()


@pytest.fixture()
def test_client(db_session):
    auth_rate_limiter.reset()
    app = create_app()

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    yield client
    app.dependency_overrides.clear()
    auth_rate_limiter.reset()
