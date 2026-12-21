from app.config import settings

ADMIN_USER = {"username": "admin_test", "password": "supersecret123"}


def get_token(client):
    client.post("/auth/register", json=ADMIN_USER)
    resp = client.post(
        "/auth/login",
        data={"username": ADMIN_USER["username"], "password": ADMIN_USER["password"]},
    )
    return resp.json()["access_token"]


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_register_and_login(client):
    token = get_token(client)
    assert token


def test_ingest_requires_api_key(client):
    resp = client.post("/ingest", json={"source": "host-1", "event_type": "login_failed"})
    assert resp.status_code in (401, 422)  # missing header


def test_ingest_single_event(client):
    resp = client.post(
        "/ingest",
        headers={"x-api-key": settings.ingest_api_key},
        json={
            "source": "host-1",
            "event_type": "login_failed",
            "source_ip": "10.0.0.5",
            "username": "root",
        },
    )
    assert resp.status_code == 201
    assert resp.json()["accepted"] == 1


def test_brute_force_rule_triggers_alert(client):
    # threshold is 5 within 60s by default: fire 5 failed logins from same IP
    for i in range(settings.brute_force_attempt_threshold):
        resp = client.post(
            "/ingest",
            headers={"x-api-key": settings.ingest_api_key},
            json={
                "source": "host-2",
                "event_type": "login_failed",
                "source_ip": "203.0.113.9",
                "username": "admin",
                "raw_payload": {"event_id": f"brute-{i}"},
            },
        )
    assert resp.status_code == 201
    assert resp.json()["alerts_triggered"] >= 1

    token = get_token(client)
    alerts_resp = client.get("/alerts", headers={"Authorization": f"Bearer {token}"})
    assert alerts_resp.status_code == 200
    rule_names = [a["rule_name"] for a in alerts_resp.json()]
    assert "brute_force_login" in rule_names


def test_events_query_requires_auth(client):
    resp = client.get("/events")
    assert resp.status_code == 401


def test_events_query_with_auth(client):
    token = get_token(client)
    resp = client.get(
        "/events",
        headers={"Authorization": f"Bearer {token}"},
        params={"source_ip": "203.0.113.9"},
    )
    assert resp.status_code == 200
    assert len(resp.json()) >= 1
