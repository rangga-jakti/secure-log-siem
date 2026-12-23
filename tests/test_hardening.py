"""Regression tests for detection precision and API hardening.

Each test pins a behavior that used to be wrong: DNS tunneling counting
normal queries, host-based alerts escaping suppression, benign processes
tripping the recon correlation, dedup ignoring geo fields, malformed
syslog returning 500, and unbounded pagination parameters.
"""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.config import settings
from app.database import Base
from app.detection.anomaly import scan_for_anomalies

HEADERS = {"x-api-key": settings.ingest_api_key}


def send(client, **event):
    event.setdefault("source", "hardening-host")
    resp = client.post("/ingest", headers=HEADERS, json=event)
    assert resp.status_code == 201, resp.text
    return resp.json()


def auth_headers(client, username="hardening_analyst"):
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


def test_dns_tunneling_counts_only_long_label_queries(client):
    # A busy resolver: threshold-minus-one normal queries, then one long
    # label. Only the long-label query counts, so no alert yet.
    for i in range(settings.dns_tunneling_query_threshold - 1):
        result = send(
            client,
            event_type="dns_query",
            source_ip="203.0.113.90",
            message=f"host{i}.example.com",
            raw_payload={"event_id": f"dns-normal-{i}"},
        )
        assert result["alerts_triggered"] == 0
    long_label = "b" * (settings.dns_tunneling_label_length + 5)
    result = send(
        client,
        event_type="dns_query",
        source_ip="203.0.113.90",
        message=f"{long_label}.example.com",
        raw_payload={"event_id": "dns-long-1"},
    )
    assert result["alerts_triggered"] == 0


def test_mass_file_change_alerts_are_suppressed_per_host(client):
    # Host-based rule with no source_ip: one burst, one alert, even
    # though every event past the threshold keeps the rule true.
    total_alerts = 0
    for i in range(settings.mass_file_change_threshold + 10):
        result = send(
            client,
            source="ransom-host-hardening",
            event_type="file_rename",
            message=f"doc-{i}.txt.locked",
            raw_payload={"event_id": f"mass-{i}"},
        )
        total_alerts += result["alerts_triggered"]
    assert total_alerts == 1


def test_benign_process_name_does_not_match_watched_tool(client):
    # "sync.exe" contains "nc.exe" as a substring but is not netcat.
    result = send(
        client,
        event_type="process_start",
        source_ip="203.0.113.91",
        message="sync.exe started",
        raw_payload={"event_id": "sync-1"},
    )
    assert result["alerts_triggered"] == 0


def test_recon_correlation_needs_a_watched_process(client):
    for port in range(2000, 2000 + settings.port_scan_port_threshold):
        send(
            client,
            event_type="connection_attempt",
            source_ip="203.0.113.92",
            destination_port=port,
            raw_payload={"event_id": f"recon-{port}"},
        )
    benign = send(
        client,
        event_type="process_start",
        source_ip="203.0.113.92",
        message="notepad.exe started",
        raw_payload={"event_id": "recon-benign"},
    )
    assert benign["alerts_triggered"] == 0

    watched = send(
        client,
        event_type="process_start",
        source_ip="203.0.113.92",
        message="mimikatz.exe started",
        raw_payload={"event_id": "recon-watched"},
    )
    # suspicious_process plus recon_then_execution.
    assert watched["alerts_triggered"] == 2


def test_dedup_fingerprint_includes_geo_fields(client):
    base = {
        "source": "geo-host",
        "event_type": "login_success",
        "username": "geo_user",
        "country": "id",
        "latitude": -6.2,
        "longitude": 106.8,
    }
    first = send(client, **base)
    assert first["accepted"] == 1

    # Same event, country case differs: storage normalizes to upper, so
    # this is a re-send, not a new event.
    resend = send(client, **{**base, "country": "ID"})
    assert resend["duplicates"] == 1

    # Different coordinates are a different event, not a duplicate.
    moved = send(client, **{**base, "latitude": 1.35, "longitude": 103.8})
    assert moved["accepted"] == 1
    assert moved["duplicates"] == 0


def test_syslog_overlong_host_is_422_not_500(client):
    line = f"<134>1 2026-12-23T00:00:00Z {'h' * 200} sshd 1 - - hello"
    resp = client.post(
        "/ingest/syslog",
        headers={**HEADERS, "Content-Type": "text/plain"},
        content=line,
    )
    assert resp.status_code == 422


def test_pagination_and_status_filter_are_validated(client):
    headers = auth_headers(client)
    assert client.get("/events?limit=0", headers=headers).status_code == 422
    assert client.get("/events?limit=-1", headers=headers).status_code == 422
    assert client.get("/events?offset=-1", headers=headers).status_code == 422
    assert client.get("/alerts?limit=0", headers=headers).status_code == 422
    assert client.get("/alerts?offset=-1", headers=headers).status_code == 422
    assert client.get("/alerts?status=bogus", headers=headers).status_code == 422
    assert client.get("/alerts?status=new", headers=headers).status_code == 200


def test_empty_source_and_oversized_message_are_rejected(client):
    resp = client.post(
        "/ingest",
        headers=HEADERS,
        json={"source": "", "event_type": "login_failed"},
    )
    assert resp.status_code == 422

    resp = client.post(
        "/ingest",
        headers=HEADERS,
        json={
            "source": "hardening-host",
            "event_type": "login_failed",
            "message": "x" * 10_001,
        },
    )
    assert resp.status_code == 422


def test_resolve_endpoint_stamps_closed_at(client):
    result = send(
        client,
        source="resolve-host",
        event_type="process_start",
        message="psexec.exe started",
        raw_payload={"event_id": "resolve-1"},
    )
    alert_id = result["alert_ids"][0]
    headers = auth_headers(client, username="hardening_resolver")
    resp = client.patch(f"/alerts/{alert_id}/resolve", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "resolved"
    assert body["source"] == "resolve-host"
    assert body["closed_at"] is not None


def test_anomaly_scan_does_not_restack_alerts(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine)()
    try:
        # Stub the feature table so the population is exactly the one
        # under test: twelve quiet sources and one clear attacker.
        import pandas as pd

        from app.detection import anomaly

        rows = [
            {
                "source_ip": f"192.0.2.{100 + host}",
                "event_count": 6,
                "distinct_event_types": 1,
                "distinct_ports": 1,
                "failed_login_ratio": 0.0,
            }
            for host in range(12)
        ]
        rows.append(
            {
                "source_ip": "203.0.113.160",
                "event_count": 8,
                "distinct_event_types": 1,
                "distinct_ports": 0,
                "failed_login_ratio": 1.0,
            }
        )
        monkeypatch.setattr(
            anomaly,
            "build_feature_table",
            lambda db, lookback_hours=24: pd.DataFrame(rows),
        )

        first = scan_for_anomalies(db, lookback_hours=24)
        assert first, "expected the scanners to be flagged"
        for alert in first:
            db.add(alert)
        db.commit()

        second = scan_for_anomalies(db, lookback_hours=24)
        assert second == []
    finally:
        db.close()
        engine.dispose()
