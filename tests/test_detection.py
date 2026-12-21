"""Detection library: credential stuffing, privilege escalation,
exfiltration, impossible travel, beaconing, correlation, MITRE mapping."""
from datetime import datetime, timedelta, timezone

from app.config import settings

HEADERS = {"x-api-key": settings.ingest_api_key}


def send(client, **event):
    event.setdefault("source", "detect-host")
    resp = client.post("/ingest", headers=HEADERS, json=event)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_credential_stuffing(client):
    result = None
    for i in range(settings.credential_stuffing_user_threshold):
        result = send(
            client,
            event_type="login_failed",
            source_ip="203.0.113.200",
            username=f"victim-{i}",
            raw_payload={"event_id": f"stuff-{i}"},
        )
    assert result["alerts_triggered"] >= 1


def test_privilege_escalation(client):
    result = send(
        client,
        event_type="admin_group_added",
        source_ip="192.0.2.60",
        username="mallory",
        message="mallory added to Domain Admins",
        raw_payload={"event_id": "privesc-1"},
    )
    assert result["alerts_triggered"] >= 1


def test_data_exfiltration(client):
    result = send(
        client,
        event_type="data_transfer",
        source_ip="192.0.2.61",
        destination_ip="198.51.100.7",
        bytes_out=settings.exfiltration_bytes_threshold + 1,
        raw_payload={"event_id": "exfil-1"},
    )
    assert result["alerts_triggered"] >= 1


def test_impossible_travel(client):
    now = datetime.now(timezone.utc)
    send(
        client,
        event_type="login_success",
        username="traveler",
        country="ID",
        latitude=-6.2,
        longitude=106.8,
        occurred_at=now.isoformat(),
        raw_payload={"event_id": "travel-1"},
    )
    result = send(
        client,
        event_type="login_success",
        username="traveler",
        country="US",
        latitude=40.7,
        longitude=-74.0,
        occurred_at=(now + timedelta(hours=1)).isoformat(),
        raw_payload={"event_id": "travel-2"},
    )
    assert result["alerts_triggered"] >= 1


def test_beaconing(client):
    base = datetime.now(timezone.utc) - timedelta(hours=1)
    result = None
    for i in range(settings.beaconing_min_events):
        result = send(
            client,
            event_type="connection_attempt",
            source_ip="192.0.2.62",
            destination_ip="198.51.100.99",
            destination_port=443,
            occurred_at=(base + timedelta(seconds=60 * i)).isoformat(),
            raw_payload={"event_id": f"beacon-{i}"},
        )
    assert result["alerts_triggered"] >= 1


def test_brute_force_then_success_correlation(client):
    for i in range(settings.brute_force_attempt_threshold):
        send(
            client,
            event_type="login_failed",
            source_ip="203.0.113.201",
            username="admin",
            raw_payload={"event_id": f"corr-fail-{i}"},
        )
    result = send(
        client,
        event_type="login_success",
        source_ip="203.0.113.201",
        username="admin",
        raw_payload={"event_id": "corr-success"},
    )
    assert result["alerts_triggered"] >= 1


def test_alerts_carry_mitre_mapping(client):
    client.post(
        "/auth/register",
        json={"username": "mitre_user", "password": "correct-horse-123"},
    )
    token = client.post(
        "/auth/login",
        data={"username": "mitre_user", "password": "correct-horse-123"},
    ).json()["access_token"]
    alerts = client.get(
        "/alerts", headers={"Authorization": f"Bearer {token}"}
    ).json()
    assert alerts
    mapped = [a for a in alerts if a["mitre_technique_id"]]
    assert mapped
    assert all(a["mitre_technique_name"] for a in mapped)


def test_repeated_alerts_are_suppressed_per_ip_and_rule(client):
    """One brute-force burst is one incident: attempts past the threshold
    must not stack identical alerts inside the suppression window."""
    total_triggered = 0
    for i in range(8):
        result = send(
            client,
            event_type="login_failed",
            source_ip="203.0.113.210",
            username=f"admin{i}",
            raw_payload={"event_id": f"suppress-{i}"},
        )
        total_triggered += result["alerts_triggered"]
    assert total_triggered == 1



def test_anomaly_scan_ignores_sources_below_min_events(monkeypatch):
    """A one-event source has no behavior to score and must never be
    flagged, while a clear attacker in the same population still is.
    The feature table is stubbed so the population is exactly the one
    under test, not whatever earlier tests left in the shared database."""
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
    rows.append({
        "source_ip": "203.0.113.211",
        "event_count": 8,
        "distinct_event_types": 1,
        "distinct_ports": 0,
        "failed_login_ratio": 1.0,
    })
    rows.append({
        "source_ip": "203.0.113.212",
        "event_count": 1,
        "distinct_event_types": 1,
        "distinct_ports": 0,
        "failed_login_ratio": 1.0,
    })
    monkeypatch.setattr(
        anomaly, "build_feature_table",
        lambda db, lookback_hours=24: pd.DataFrame(rows),
    )

    flagged = {a.source_ip for a in anomaly.scan_for_anomalies(db=None)}
    assert "203.0.113.212" not in flagged
    assert "203.0.113.211" in flagged
