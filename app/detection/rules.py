"""
Rule-based detection. Deliberately simple and explainable, every alert this
layer produces can be traced to one plain-English condition. This is what
runs on every single ingested event, before the heavier anomaly model.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session
from sqlalchemy import func

from app import models
from app.config import settings


def check_brute_force(db: Session, event: models.Event) -> Optional[models.Alert]:
    """
    N+ failed logins from the same source IP within a rolling time window
    = classic brute-force / credential-stuffing pattern.
    """
    if event.event_type != "login_failed" or not event.source_ip:
        return None

    window_start = datetime.now(timezone.utc) - timedelta(
        seconds=settings.brute_force_window_seconds
    )
    # Cap the count at the threshold: the rule only needs to know whether
    # the threshold was crossed, and counting every matching row gets
    # slower exactly when an attack is flooding the table.
    capped = (
        db.query(models.Event.id)
        .filter(
            models.Event.event_type == "login_failed",
            models.Event.source_ip == event.source_ip,
            models.Event.received_at >= window_start,
        )
        .limit(settings.brute_force_attempt_threshold)
        .subquery()
    )
    recent_failures = db.query(func.count()).select_from(capped).scalar()

    if recent_failures >= settings.brute_force_attempt_threshold:
        return models.Alert(
            rule_name="brute_force_login",
            severity=models.Severity.high,
            description=(
                f"At least {recent_failures} failed login attempts from {event.source_ip} "
                f"within {settings.brute_force_window_seconds}s"
            ),
            source_ip=event.source_ip,
            triggering_event=event,
        )
    return None


def check_port_scan(db: Session, event: models.Event) -> Optional[models.Alert]:
    """
    A single source IP touching many distinct destination ports in a short
    window looks like reconnaissance (nmap-style scanning), not normal traffic.
    """
    if event.event_type != "connection_attempt" or not event.source_ip:
        return None

    window_start = datetime.now(timezone.utc) - timedelta(
        seconds=settings.port_scan_window_seconds
    )
    capped = (
        db.query(models.Event.destination_port)
        .filter(
            models.Event.event_type == "connection_attempt",
            models.Event.source_ip == event.source_ip,
            models.Event.received_at >= window_start,
        )
        .distinct()
        .limit(settings.port_scan_port_threshold)
        .subquery()
    )
    distinct_ports = db.query(func.count()).select_from(capped).scalar()

    if distinct_ports >= settings.port_scan_port_threshold:
        return models.Alert(
            rule_name="port_scan",
            severity=models.Severity.medium,
            description=(
                f"{event.source_ip} touched at least {distinct_ports} distinct ports "
                f"within {settings.port_scan_window_seconds}s"
            ),
            source_ip=event.source_ip,
            triggering_event=event,
        )
    return None


def check_privileged_process(db: Session, event: models.Event) -> Optional[models.Alert]:
    """
    Flags process-start events that name a small set of tools commonly used
    for credential dumping / lateral movement (e.g. from an EDR-style feed
    like windows-security-monitor). Static list kept short and explicit on
    purpose, this is a tripwire, not a full detection product.
    """
    watched_process_keywords = {"mimikatz", "psexec", "procdump", "netcat", "nc.exe"}

    if event.event_type != "process_start" or not event.message:
        return None

    lowered = event.message.lower()
    hit = next((kw for kw in watched_process_keywords if kw in lowered), None)
    if hit:
        return models.Alert(
            rule_name="suspicious_process",
            severity=models.Severity.critical,
            description=f"Watched process pattern '{hit}' seen on {event.source}: {event.message}",
            source_ip=event.source_ip,
            triggering_event=event,
        )
    return None


# Each rule only cares about one event type, so dispatch on it instead of
# calling every rule for every event. Adding a rule stays a one-line change.


# ---------------------------------------------------------------------------
# Detection library: each rule maps to a MITRE ATT&CK technique so alerts
# can be triaged in the vocabulary analysts already use.
# ---------------------------------------------------------------------------

MITRE = {
    "brute_force_login": ("T1110", "Brute Force"),
    "credential_stuffing": ("T1110.004", "Credential Stuffing"),
    "port_scan": ("T1046", "Network Service Discovery"),
    "suspicious_process": ("T1059", "Command and Scripting Interpreter"),
    "privilege_escalation": ("T1068", "Exploitation for Privilege Escalation"),
    "data_exfiltration": ("T1048", "Exfiltration Over Alternative Protocol"),
    "impossible_travel": ("T1078", "Valid Accounts"),
    "beaconing": ("T1071", "Application Layer Protocol"),
    "brute_force_then_success": ("T1110", "Brute Force"),
    "recon_then_execution": ("T1046", "Network Service Discovery"),
}


def _alert(rule_name, severity, description, event):
    technique_id, technique_name = MITRE.get(rule_name, (None, None))
    return models.Alert(
        rule_name=rule_name,
        severity=severity,
        description=description,
        source_ip=event.source_ip,
        triggering_event=event,
        mitre_technique_id=technique_id,
        mitre_technique_name=technique_name,
    )


def _window(seconds: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


def check_credential_stuffing(db, event):
    """Many distinct usernames failing from one IP = credential stuffing,
    as opposed to brute force against a single account."""
    if event.event_type != "login_failed" or not event.source_ip:
        return None
    capped = (
        db.query(models.Event.username)
        .filter(
            models.Event.event_type == "login_failed",
            models.Event.source_ip == event.source_ip,
            models.Event.username.isnot(None),
            models.Event.received_at >= _window(
                settings.credential_stuffing_window_seconds
            ),
        )
        .distinct()
        .limit(settings.credential_stuffing_user_threshold)
        .subquery()
    )
    distinct_users = db.query(func.count()).select_from(capped).scalar()
    if distinct_users >= settings.credential_stuffing_user_threshold:
        return _alert(
            "credential_stuffing",
            models.Severity.high,
            f"{event.source_ip} tried at least {distinct_users} distinct "
            f"usernames within {settings.credential_stuffing_window_seconds}s",
            event,
        )
    return None


def check_privilege_escalation(db, event):
    if event.event_type not in (
        "privilege_escalation",
        "admin_group_added",
        "sudo_command",
    ):
        return None
    return _alert(
        "privilege_escalation",
        models.Severity.high,
        f"Privilege escalation signal on {event.source}: "
        f"{event.message or event.event_type}",
        event,
    )


def check_data_exfiltration(db, event):
    """Large outbound transfer, single event or summed over the window."""
    if not event.bytes_out:
        return None
    total = event.bytes_out
    if event.source_ip:
        window_total = (
            db.query(func.coalesce(func.sum(models.Event.bytes_out), 0))
            .filter(
                models.Event.source_ip == event.source_ip,
                models.Event.received_at
                >= _window(settings.exfiltration_window_seconds),
            )
            .scalar()
        )
        total = max(total, int(window_total or 0))
    if total >= settings.exfiltration_bytes_threshold:
        return _alert(
            "data_exfiltration",
            models.Severity.critical,
            f"{event.source} sent {total / 1_000_000:.1f} MB outbound "
            f"within {settings.exfiltration_window_seconds}s",
            event,
        )
    return None


def _haversine_km(lat1, lon1, lat2, lon2) -> float:
    import math

    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    )
    return 2 * radius * math.asin(math.sqrt(a))


def _event_time(event) -> datetime:
    when = event.occurred_at or event.received_at or datetime.now(timezone.utc)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def check_impossible_travel(db, event):
    """Same user logging in from two places faster than physically possible."""
    if event.event_type != "login_success" or not event.username:
        return None
    previous = (
        db.query(models.Event)
        .filter(
            models.Event.event_type == "login_success",
            models.Event.username == event.username,
            models.Event.id != event.id,
        )
        .order_by(models.Event.received_at.desc())
        .first()
    )
    if previous is None:
        return None
    hours = abs((_event_time(event) - _event_time(previous)).total_seconds()) / 3600
    if (
        event.latitude is not None
        and event.longitude is not None
        and previous.latitude is not None
        and previous.longitude is not None
        and hours > 0
    ):
        distance = _haversine_km(
            previous.latitude, previous.longitude, event.latitude, event.longitude
        )
        speed = distance / hours
        if speed > settings.impossible_travel_speed_kmh and distance > 100:
            return _alert(
                "impossible_travel",
                models.Severity.high,
                f"User {event.username} logged in {distance:.0f} km apart "
                f"within {hours:.2f}h ({speed:.0f} km/h)",
                event,
            )
        return None
    if (
        event.country
        and previous.country
        and event.country != previous.country
        and hours < 2
    ):
        return _alert(
            "impossible_travel",
            models.Severity.high,
            f"User {event.username} logged in from {previous.country} and "
            f"{event.country} within {hours:.2f}h",
            event,
        )
    return None


def check_beaconing(db, event):
    """Regular-interval connections to the same destination = C2 beaconing.
    Regularity is measured with the coefficient of variation of intervals."""
    if event.event_type != "connection_attempt" or not event.source_ip:
        return None
    if not event.destination_ip:
        return None
    events = (
        db.query(models.Event)
        .filter(
            models.Event.event_type == "connection_attempt",
            models.Event.source_ip == event.source_ip,
            models.Event.destination_ip == event.destination_ip,
            models.Event.destination_port == event.destination_port,
            models.Event.received_at >= _window(settings.beaconing_window_seconds),
        )
        .order_by(models.Event.received_at.asc())
        .all()
    )
    if len(events) < settings.beaconing_min_events:
        return None
    times = sorted(_event_time(e) for e in events)
    intervals = [
        (b - a).total_seconds() for a, b in zip(times, times[1:])
    ]
    intervals = [i for i in intervals if i > 0]
    if len(intervals) < settings.beaconing_min_events - 1:
        return None
    mean = sum(intervals) / len(intervals)
    if mean <= 0:
        return None
    variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
    cv = (variance ** 0.5) / mean
    if cv < 0.2:
        return _alert(
            "beaconing",
            models.Severity.high,
            f"{event.source_ip} connected to {event.destination_ip}:"
            f"{event.destination_port} {len(events)} times at regular "
            f"~{mean:.0f}s intervals (CV {cv:.2f})",
            event,
        )
    return None


def check_correlations(db, event):
    """Multi-event correlation: sequences that mean more together."""
    alerts = []
    window_start = _window(settings.correlation_window_seconds)
    if event.event_type == "login_success" and event.source_ip:
        failures = (
            db.query(func.count(models.Event.id))
            .filter(
                models.Event.event_type == "login_failed",
                models.Event.source_ip == event.source_ip,
                models.Event.received_at >= window_start,
            )
            .scalar()
        )
        if failures >= settings.brute_force_attempt_threshold:
            alerts.append(
                _alert(
                    "brute_force_then_success",
                    models.Severity.critical,
                    f"Successful login from {event.source_ip} after "
                    f"{failures} failed attempts within "
                    f"{settings.correlation_window_seconds}s",
                    event,
                )
            )
    if event.event_type == "process_start" and event.source_ip:
        scans = (
            db.query(func.count(models.Event.id))
            .filter(
                models.Event.event_type == "connection_attempt",
                models.Event.source_ip == event.source_ip,
                models.Event.received_at >= window_start,
            )
            .scalar()
        )
        if scans >= settings.port_scan_port_threshold:
            alerts.append(
                _alert(
                    "recon_then_execution",
                    models.Severity.critical,
                    f"Suspicious process on {event.source} after "
                    f"{scans} connection attempts from {event.source_ip} "
                    f"within {settings.correlation_window_seconds}s",
                    event,
                )
            )
    return alerts


RULES_BY_EVENT_TYPE = {
    "login_failed": [check_brute_force, check_credential_stuffing],
    "login_success": [check_impossible_travel],
    "connection_attempt": [check_port_scan, check_beaconing],
    "process_start": [check_privileged_process],
    "privilege_escalation": [check_privilege_escalation],
    "admin_group_added": [check_privilege_escalation],
    "sudo_command": [check_privilege_escalation],
    "data_transfer": [check_data_exfiltration],
    "file_upload": [check_data_exfiltration],
}


def _recently_alerted(db: Session, rule_name: str, source_ip) -> bool:
    """True if this rule already fired for this source IP inside the
    suppression window. Threshold rules stay true for every event past
    the threshold, so without this check one burst produces a stack of
    identical alerts and trains the operator to ignore the queue."""
    if not source_ip:
        return False
    window_start = _window(settings.alert_suppression_window_seconds)
    return (
        db.query(models.Alert.id)
        .filter(
            models.Alert.rule_name == rule_name,
            models.Alert.source_ip == source_ip,
            models.Alert.created_at >= window_start,
        )
        .first()
        is not None
    )


def run_rules(db: Session, event: models.Event) -> list[models.Alert]:
    triggered = []
    for rule in RULES_BY_EVENT_TYPE.get(event.event_type, []):
        alert = rule(db, event)
        if alert:
            triggered.append(alert)
    # Exfiltration can ride on any event type that reports bytes_out.
    if event.bytes_out and event.event_type not in ("data_transfer", "file_upload"):
        alert = check_data_exfiltration(db, event)
        if alert:
            triggered.append(alert)
    triggered.extend(check_correlations(db, event))
    for alert in triggered:
        if not alert.mitre_technique_id and alert.rule_name in MITRE:
            alert.mitre_technique_id, alert.mitre_technique_name = MITRE[
                alert.rule_name
            ]
    # One incident, one alert per rule per source IP per suppression
    # window. The first alert carries the signal; repeats inside the
    # window are held back instead of flooding the queue.
    kept = []
    seen = set()
    for alert in triggered:
        key = (alert.rule_name, alert.source_ip)
        if key in seen:
            continue
        seen.add(key)
        if _recently_alerted(db, alert.rule_name, alert.source_ip):
            continue
        kept.append(alert)
    return kept
