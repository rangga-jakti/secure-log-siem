"""
Ingestion helpers: event fingerprinting for deduplication and syslog parsing.

Agents retry. Without dedup, one retried batch becomes N stored events and
N duplicate alerts, which is how a SIEM trains its operator to ignore it.
The fingerprint is a hash of the canonical event fields, and an identical
fingerprint inside a short window is treated as a re-send, not new signal.
"""
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from pydantic import ValidationError
from sqlalchemy.orm import Session

from app import models, schemas
from app.config import settings


def event_fingerprint(event_in: schemas.EventIn) -> str:
    canonical = {
        "source": event_in.source,
        "event_type": event_in.event_type,
        "source_ip": event_in.source_ip,
        "destination_port": event_in.destination_port,
        "username": event_in.username,
        "message": event_in.message,
        "raw_payload": event_in.raw_payload,
        "destination_ip": event_in.destination_ip,
        "bytes_out": event_in.bytes_out,
        # Normalized the same way storage normalizes it, so "us" and
        # "US" fingerprint as the same event instead of two.
        "country": event_in.country.upper() if event_in.country else None,
        "latitude": event_in.latitude,
        "longitude": event_in.longitude,
        "occurred_at": event_in.occurred_at.isoformat() if event_in.occurred_at else None,
    }
    blob = json.dumps(canonical, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def is_duplicate(db: Session, fingerprint: str) -> bool:
    window_start = datetime.now(timezone.utc) - timedelta(
        seconds=settings.ingest_dedup_window_seconds
    )
    return (
        db.query(models.Event.id)
        .filter(
            models.Event.fingerprint == fingerprint,
            models.Event.received_at >= window_start,
        )
        .first()
        is not None
    )


# RFC 5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d)\s+"
    r"(?P<timestamp>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+(?:-|\[.*?\])\s*(?P<message>.*)$"
)
# RFC 3164: <PRI>Mmm dd hh:mm:ss HOSTNAME TAG: MSG
_RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<app>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)

_SEVERITY_NAMES = [
    "emergency", "alert", "critical", "error",
    "warning", "notice", "info", "debug",
]

# Message patterns worth promoting from generic syslog to a typed event, so
# the rule engine can act on them like any JSON-ingested event.
_MESSAGE_PATTERNS = [
    (re.compile(r"failed password|authentication failure|login failed", re.I),
     "login_failed"),
    (re.compile(r"accepted password|session opened|login success", re.I),
     "login_success"),
    (re.compile(r"COMMAND=", re.I),
     "privilege_escalation"),
]


def parse_syslog(line: str) -> Optional[schemas.EventIn]:
    """Parse one RFC 5424 or RFC 3164 syslog line into an EventIn."""
    line = line.strip()
    if not line:
        return None
    match = _RFC5424.match(line) or _RFC3164.match(line)
    if not match:
        return None
    parts = match.groupdict()
    pri = int(parts["pri"])
    # Priority is facility * 8 + severity, facilities run 0 to 23, so
    # anything above 191 is not a real syslog priority.
    if pri > 191:
        return None
    facility, severity = divmod(pri, 8)
    message = parts["message"].strip()

    event_type = "syslog"
    for pattern, typed in _MESSAGE_PATTERNS:
        if pattern.search(message):
            event_type = typed
            break

    username_match = re.search(r"\bfor (?:invalid user )?(\S+)", message)
    ip_match = re.search(r"\bfrom (\d{1,3}(?:\.\d{1,3}){3})\b", message)
    source_ip = None
    if ip_match and all(int(octet) <= 255 for octet in ip_match.group(1).split(".")):
        source_ip = ip_match.group(1)

    try:
        return schemas.EventIn(
            source=parts["host"],
            event_type=event_type,
            source_ip=source_ip,
            username=username_match.group(1) if username_match else None,
            message=message,
            raw_payload={
                "format": "syslog",
                "facility": facility,
                "severity": _SEVERITY_NAMES[severity],
                "app": parts["app"],
                "timestamp": parts["timestamp"],
                "line": line,
            },
        )
    except ValidationError:
        # An over-long host or username is a malformed line for this
        # API, reported as 422 by the caller, never a 500.
        return None
