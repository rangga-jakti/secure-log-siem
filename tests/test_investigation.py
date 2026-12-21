"""Alert investigation workflow and webhook delivery."""
import hashlib
import hmac
import json

from app.config import settings
from app import webhooks


def auth_headers(client, username="analyst"):
    client.post(
        "/auth/register",
        json={"username": username, "password": "correct-horse-123"},
    )
    token = client.post(
        "/auth/login",
        data={"username": username, "password": "correct-horse-123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def make_alert(client):
    resp = client.post(
        "/ingest",
        headers={"x-api-key": settings.ingest_api_key},
        json={
            "source": "investigate-host",
            "event_type": "process_start",
            "message": "mimikatz.exe started",
            "raw_payload": {"event_id": "investigate-1"},
        },
    )
    assert resp.status_code == 201
    return resp.json()["alert_ids"][0]


def test_investigation_workflow(client):
    headers = auth_headers(client)
    alert_id = make_alert(client)

    alert = client.get(f"/alerts/{alert_id}", headers=headers).json()
    assert alert["status"] == "new"

    acked = client.patch(
        f"/alerts/{alert_id}", headers=headers, json={"status": "acknowledged"}
    ).json()
    assert acked["status"] == "acknowledged"
    assert acked["assignee"] == "analyst"

    assigned = client.patch(
        f"/alerts/{alert_id}",
        headers=headers,
        json={"status": "investigating", "assignee": "senior-analyst"},
    ).json()
    assert assigned["assignee"] == "senior-analyst"

    note = client.post(
        f"/alerts/{alert_id}/notes",
        headers=headers,
        json={"body": "Host isolated, checking credential exposure."},
    )
    assert note.status_code == 201
    notes = client.get(f"/alerts/{alert_id}/notes", headers=headers).json()
    assert len(notes) == 1
    assert notes[0]["author"] == "analyst"

    closed = client.patch(
        f"/alerts/{alert_id}", headers=headers, json={"status": "closed"}
    ).json()
    assert closed["status"] == "closed"
    assert closed["resolved"] is True

    bad = client.patch(
        f"/alerts/{alert_id}", headers=headers, json={"status": "bogus"}
    )
    assert bad.status_code == 422


def test_webhook_delivery_is_signed(client, monkeypatch):
    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

    def fake_post(url, content, headers, timeout):
        captured["url"] = url
        captured["body"] = content
        captured["headers"] = headers
        return FakeResponse()

    monkeypatch.setattr(settings, "webhook_url", "https://example.invalid/hook")
    monkeypatch.setattr(settings, "webhook_secret", "webhook-test-secret")
    monkeypatch.setattr(webhooks.httpx, "post", fake_post)

    resp = client.post(
        "/ingest",
        headers={"x-api-key": settings.ingest_api_key},
        json={
            "source": "webhook-host",
            "event_type": "process_start",
            "message": "netcat listener started",
            "raw_payload": {"event_id": "webhook-1"},
        },
    )
    assert resp.status_code == 201
    assert captured["url"] == "https://example.invalid/hook"
    payload = json.loads(captured["body"])
    assert payload["rule_name"] == "suspicious_process"
    expected = hmac.new(
        b"webhook-test-secret", captured["body"], hashlib.sha256
    ).hexdigest()
    assert captured["headers"]["x-siem-signature"] == f"sha256={expected}"


def test_webhook_failure_does_not_fail_ingest(client, monkeypatch):
    def failing_post(url, content, headers, timeout):
        raise webhooks.httpx.ConnectError("down")

    monkeypatch.setattr(settings, "webhook_url", "https://example.invalid/hook")
    monkeypatch.setattr(webhooks.httpx, "post", failing_post)
    resp = client.post(
        "/ingest",
        headers={"x-api-key": settings.ingest_api_key},
        json={
            "source": "webhook-host-2",
            "event_type": "process_start",
            "message": "procdump.exe started",
            "raw_payload": {"event_id": "webhook-2"},
        },
    )
    assert resp.status_code == 201
    assert resp.json()["alerts_triggered"] >= 1
