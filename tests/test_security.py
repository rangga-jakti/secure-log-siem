"""Critical-path security tests: auth, tokens, ingest validation, rules,
rate limiting, security headers, and legacy password-hash migration."""
import bcrypt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import auth, models  # noqa: F401  (registers models on Base.metadata)
from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.rate_limit import reset_rate_limits


def register(client, username, password="correct-horse-123"):
    return client.post(
        "/auth/register", json={"username": username, "password": password}
    )


def login(client, username, password):
    return client.post(
        "/auth/login", data={"username": username, "password": password}
    )


def test_login_success_and_failure(client):
    assert register(client, "login_user").status_code == 201

    ok = login(client, "login_user", "correct-horse-123")
    assert ok.status_code == 200
    assert ok.json()["access_token"]

    wrong = login(client, "login_user", "wrong-password-123")
    assert wrong.status_code == 401

    unknown = login(client, "no_such_user", "correct-horse-123")
    assert unknown.status_code == 401


def test_expired_token_is_rejected(client):
    assert register(client, "expiry_user").status_code == 201
    expired = auth.create_access_token("expiry_user", expires_minutes=-1)
    resp = client.get("/events", headers={"Authorization": f"Bearer {expired}"})
    assert resp.status_code == 401


def test_ingest_valid_and_invalid_events(client):
    headers = {"x-api-key": settings.ingest_api_key}

    valid = client.post(
        "/ingest",
        headers=headers,
        json={
            "source": "host-9",
            "event_type": "login_success",
            "source_ip": "192.0.2.10",
            "username": "alice",
        },
    )
    assert valid.status_code == 201
    assert valid.json()["accepted"] == 1

    missing_fields = client.post(
        "/ingest", headers=headers, json={"source": "host-9"}
    )
    assert missing_fields.status_code == 422

    bad_port = client.post(
        "/ingest",
        headers=headers,
        json={
            "source": "host-9",
            "event_type": "connection_attempt",
            "destination_port": 70000,
        },
    )
    assert bad_port.status_code == 422

    wrong_key = client.post(
        "/ingest",
        headers={"x-api-key": "not-the-real-key"},
        json={"source": "host-9", "event_type": "login_success"},
    )
    assert wrong_key.status_code == 401


def test_suspicious_process_rule_triggers_alert(client):
    resp = client.post(
        "/ingest",
        headers={"x-api-key": settings.ingest_api_key},
        json={
            "source": "host-10",
            "event_type": "process_start",
            "source_ip": "192.0.2.11",
            "message": "mimikatz.exe started",
        },
    )
    assert resp.status_code == 201
    assert resp.json()["alerts_triggered"] >= 1


def test_security_headers_present(client):
    resp = client.get("/health")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"


def test_login_rate_limit(client, monkeypatch):
    monkeypatch.setattr(settings, "login_rate_limit_per_minute", 3)
    reset_rate_limits()
    statuses = [
        login(client, "rate_limited_user", "wrong-password-123").status_code
        for _ in range(4)
    ]
    assert statuses[:3] == [401, 401, 401]
    assert statuses[3] == 429


def test_ingest_rate_limit(client, monkeypatch):
    monkeypatch.setattr(settings, "ingest_rate_limit_per_minute", 2)
    reset_rate_limits()
    headers = {"x-api-key": settings.ingest_api_key}
    payload = {"source": "host-11", "event_type": "login_success"}
    statuses = [
        client.post("/ingest", headers=headers, json=payload).status_code
        for _ in range(3)
    ]
    assert statuses == [201, 201, 429]


def test_password_hash_roundtrip_and_long_passwords():
    hashed = auth.hash_password("a" * 100)
    assert auth.verify_password("a" * 100, hashed)
    assert not auth.verify_password("a" * 99 + "b", hashed)


def test_legacy_passlib_bcrypt_hash_still_verifies_and_upgrades():
    # passlib's bcrypt scheme stored a plain bcrypt hash of the raw password.
    legacy = bcrypt.hashpw(b"legacy-password-123", bcrypt.gensalt()).decode()
    ok, needs_rehash = auth.verify_password_with_upgrade(
        "legacy-password-123", legacy
    )
    assert ok
    assert needs_rehash

    ok, needs_rehash = auth.verify_password_with_upgrade("wrong-password", legacy)
    assert not ok
    assert not needs_rehash


def test_settings_reject_weak_or_missing_secrets():
    from pydantic import ValidationError

    from app.config import Settings

    with pytest.raises(ValidationError):
        Settings(secret_key="short", ingest_api_key="x" * 20)
    with pytest.raises(ValidationError):
        Settings(secret_key="x" * 40, ingest_api_key="short")


def test_port_scan_rule_triggers_alert(client):
    headers = {"x-api-key": settings.ingest_api_key}
    resp = None
    for port in range(1, settings.port_scan_port_threshold + 1):
        resp = client.post(
            "/ingest",
            headers=headers,
            json={
                "source": "edge-firewall",
                "event_type": "connection_attempt",
                "source_ip": "198.51.100.99",
                "destination_port": port,
                "raw_payload": {"event_id": f"scan-{port}"},
            },
        )
    assert resp.status_code == 201
    assert resp.json()["alerts_triggered"] >= 1


def test_alert_resolve_flow(client):
    assert register(client, "resolver_user").status_code == 201
    token = login(client, "resolver_user", "correct-horse-123").json()[
        "access_token"
    ]
    headers = {"Authorization": f"Bearer {token}"}
    client.post(
        "/ingest",
        headers={"x-api-key": settings.ingest_api_key},
        json={
            "source": "host-12",
            "event_type": "process_start",
            "message": "psexec.exe started",
        },
    )
    alerts = client.get("/alerts", headers=headers).json()
    assert alerts
    alert_id = alerts[0]["id"]
    resolved = client.patch(f"/alerts/{alert_id}/resolve", headers=headers)
    assert resolved.status_code == 200
    assert resolved.json()["resolved"] is True
    missing = client.patch("/alerts/999999/resolve", headers=headers)
    assert missing.status_code == 404


@pytest.mark.parametrize("bootstrap_enabled", [False, True])
def test_first_user_admin_bootstrap_flag(monkeypatch, bootstrap_enabled):
    # Fresh, empty users table per case, isolated from the shared test DB,
    # so "first user" really means first.
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "bootstrap_first_user_admin", bootstrap_enabled)
    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as fresh_client:
            resp = register(fresh_client, "bootstrap_user")
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()

    assert resp.status_code == 201
    assert resp.json()["is_admin"] is bootstrap_enabled
