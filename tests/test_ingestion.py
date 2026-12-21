"""Deduplication, batch limits, and syslog ingestion."""
from app.config import settings
from app.ingestion import parse_syslog

HEADERS = {"x-api-key": settings.ingest_api_key}
EVENT = {
    "source": "dedup-host",
    "event_type": "login_failed",
    "source_ip": "192.0.2.50",
    "username": "root",
    "raw_payload": {"event_id": "evt-dedup-1"},
}


def test_duplicate_event_is_counted_not_stored(client):
    first = client.post("/ingest", headers=HEADERS, json=EVENT)
    assert first.status_code == 201
    assert first.json()["accepted"] == 1
    assert first.json()["duplicates"] == 0

    retry = client.post("/ingest", headers=HEADERS, json=EVENT)
    assert retry.status_code == 201
    assert retry.json()["accepted"] == 0
    assert retry.json()["duplicates"] == 1


def test_duplicate_inside_one_batch(client):
    event = dict(EVENT, raw_payload={"event_id": "evt-dedup-batch"})
    resp = client.post("/ingest", headers=HEADERS, json=[event, event])
    assert resp.status_code == 201
    assert resp.json()["accepted"] == 1
    assert resp.json()["duplicates"] == 1


def test_distinct_event_ids_are_not_duplicates(client):
    for i in range(3):
        event = dict(EVENT, raw_payload={"event_id": f"evt-distinct-{i}"})
        resp = client.post("/ingest", headers=HEADERS, json=event)
        assert resp.json()["accepted"] == 1


def test_oversized_batch_rejected(client, monkeypatch):
    monkeypatch.setattr(settings, "ingest_max_batch_size", 2)
    resp = client.post("/ingest", headers=HEADERS, json=[EVENT, EVENT, EVENT])
    assert resp.status_code == 413


def test_parse_syslog_rfc5424():
    event = parse_syslog(
        "<38>1 2026-12-21T10:00:00Z web-01 sshd 1234 - - "
        "Failed password for root from 203.0.113.7 port 22 ssh2"
    )
    assert event is not None
    assert event.source == "web-01"
    assert event.event_type == "login_failed"
    assert event.source_ip == "203.0.113.7"
    assert event.username == "root"
    assert event.raw_payload["severity"] == "info"


def test_parse_syslog_rfc3164():
    event = parse_syslog(
        "<86>Dec 21 10:00:00 db-01 sudo: alice : TTY=pts/0 ; "
        "COMMAND=/usr/bin/systemctl restart api"
    )
    assert event is not None
    assert event.source == "db-01"
    assert event.event_type == "privilege_escalation"


def test_parse_syslog_rejects_garbage():
    assert parse_syslog("this is not syslog at all") is None
    assert parse_syslog("") is None


def test_syslog_endpoint_ingests_and_rejects_bad_lines(client):
    ok = client.post(
        "/ingest/syslog",
        headers={**HEADERS, "content-type": "text/plain"},
        content=(
            "<38>1 2026-12-21T10:01:00Z web-02 sshd 99 - - "
            "Accepted password for alice from 192.0.2.9 port 22 ssh2\n"
        ),
    )
    assert ok.status_code == 201
    assert ok.json()["accepted"] == 1

    bad = client.post(
        "/ingest/syslog",
        headers={**HEADERS, "content-type": "text/plain"},
        content="not a syslog line\n",
    )
    assert bad.status_code == 422
    assert "Line 1" in bad.json()["detail"]
