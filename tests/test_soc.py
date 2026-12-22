"""SOC stats endpoint plus DNS tunneling and mass file change rules."""
from app.config import settings

HEADERS = {"x-api-key": settings.ingest_api_key}


def send(client, **event):
    event.setdefault("source", "soc-host")
    resp = client.post("/ingest", headers=HEADERS, json=event)
    assert resp.status_code == 201, resp.text
    return resp.json()


def auth_headers(client, username="soc_analyst"):
    client.post(
        "/auth/register",
        json={"username": username, "password": "correct-horse-123"},
    )
    resp = client.post(
        "/auth/login",
        data={"username": username, "password": "correct-horse-123"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_dns_tunneling(client):
    long_label = "a" * (settings.dns_tunneling_label_length + 10)
    result = None
    for i in range(settings.dns_tunneling_query_threshold):
        result = send(
            client,
            event_type="dns_query",
            source_ip="203.0.113.77",
            message=f"{long_label}{i}.example.com",
            raw_payload={"event_id": f"dns-{i}"},
        )
    assert result["alerts_triggered"] >= 1


def test_short_dns_queries_do_not_alert(client):
    result = send(
        client,
        event_type="dns_query",
        source_ip="203.0.113.78",
        message="www.example.com",
        raw_payload={"event_id": "dns-short-1"},
    )
    assert result["alerts_triggered"] == 0


def test_mass_file_change(client):
    result = None
    for i in range(settings.mass_file_change_threshold):
        result = send(
            client,
            source="ransom-host",
            event_type="file_rename",
            message=f"file-{i}.txt.locked",
            raw_payload={"event_id": f"rename-{i}"},
        )
    assert result["alerts_triggered"] >= 1


def test_soc_stats_shape_and_counts(client):
    send(
        client,
        event_type="admin_group_added",
        source_ip="192.0.2.99",
        username="mallory",
        message="mallory added to Domain Admins",
        raw_payload={"event_id": "soc-stats-1"},
    )
    resp = client.get("/stats/soc?hours=24", headers=auth_headers(client))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["window_hours"] == 24
    assert body["total_events"] >= 1
    assert body["open_alerts"] >= 1
    assert set(body["severity"]) == {"low", "medium", "high", "critical"}
    assert sum(body["severity"].values()) >= 1
    assert len(body["timeline"]) == 24
    # The suite shares one database, so exact rows depend on test order.
    assert body["agents"] and all("events" in a for a in body["agents"])
    assert body["top_sources"] and all("count" in s for s in body["top_sources"])


def test_soc_stats_requires_auth(client):
    assert client.get("/stats/soc").status_code == 401
