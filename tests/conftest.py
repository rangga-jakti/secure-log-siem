import os

# Test-only settings, set before the app is imported. The app itself has no
# default secrets, so tests provide their own throwaway values here.
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_siem.db")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-pytest-only-0123456789")
os.environ.setdefault("INGEST_API_KEY", "test-ingest-key-for-pytest")

import pytest
from fastapi.testclient import TestClient

from app import models  # noqa: F401  (registers models on Base.metadata)
from app.database import Base, engine
from app.main import app
from app.rate_limit import reset_rate_limits

# Tests create the schema directly from models rather than running Alembic
# migrations, which keeps the suite fast and focused on app behavior.
Base.metadata.create_all(bind=engine)


@pytest.fixture()
def client():
    reset_rate_limits()
    with TestClient(app) as test_client:
        yield test_client
    reset_rate_limits()


@pytest.fixture(scope="session", autouse=True)
def cleanup_test_db():
    yield
    # Windows keeps a file handle open on the sqlite connection until the
    # engine's pool is explicitly disposed, which blocks deleting the file
    # here (this is a no-op-safe call on other platforms too).
    engine.dispose()
    if os.path.exists("./test_siem.db"):
        os.remove("./test_siem.db")
