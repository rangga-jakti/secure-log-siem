"""Server-side SOC aggregates for the dashboard.

The overview used to download up to 500 raw events and aggregate in the
browser. These counts run in SQL instead, so the dashboard stays fast
while the events table grows.
"""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app import auth, models
from app.database import get_db

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get("/soc")
def soc_stats(
    hours: int = Query(default=24, ge=1, le=168),
    db: Session = Depends(get_db),
    _user: models.User = Depends(auth.get_current_user),
):
    since = datetime.now(timezone.utc) - timedelta(hours=hours)

    severity_rows = (
        db.query(models.Alert.severity, func.count(models.Alert.id))
        .filter(models.Alert.created_at >= since)
        .group_by(models.Alert.severity)
        .all()
    )
    severity = {s.value: 0 for s in models.Severity}
    for sev, count in severity_rows:
        severity[sev.value if hasattr(sev, "value") else str(sev)] = count

    open_alerts = (
        db.query(func.count(models.Alert.id))
        .filter(models.Alert.resolved.is_(False))
        .scalar()
    )
    total_events = (
        db.query(func.count(models.Event.id))
        .filter(models.Event.received_at >= since)
        .scalar()
    )

    top_sources = [
        {"source_ip": ip, "count": count}
        for ip, count in (
            db.query(models.Alert.source_ip, func.count(models.Alert.id))
            .filter(
                models.Alert.created_at >= since,
                models.Alert.source_ip.isnot(None),
            )
            .group_by(models.Alert.source_ip)
            .order_by(func.count(models.Alert.id).desc())
            .limit(6)
            .all()
        )
    ]

    agents = [
        {
            "source": source,
            "events": count,
            "last_seen": last_seen.isoformat() if last_seen else None,
        }
        for source, count, last_seen in (
            db.query(
                models.Event.source,
                func.count(models.Event.id),
                func.max(models.Event.received_at),
            )
            .filter(models.Event.received_at >= since)
            .group_by(models.Event.source)
            .order_by(func.count(models.Event.id).desc())
            .limit(20)
            .all()
        )
    ]

    # Hourly buckets computed in Python over timestamps only, which keeps
    # the query portable across SQLite and Postgres date functions.
    event_times = [
        row[0]
        for row in db.query(models.Event.received_at)
        .filter(models.Event.received_at >= since)
        .all()
    ]
    alert_times = [
        row[0]
        for row in db.query(models.Alert.created_at)
        .filter(models.Alert.created_at >= since)
        .all()
    ]
    timeline = [
        {
            "hour_start": (since + timedelta(hours=i)).isoformat(),
            "events": 0,
            "alerts": 0,
        }
        for i in range(hours)
    ]
    for key, times in (("events", event_times), ("alerts", alert_times)):
        for t in times:
            aware = _aware(t)
            if aware is None:
                continue
            idx = int((aware - since).total_seconds() // 3600)
            if 0 <= idx < hours:
                timeline[idx][key] += 1

    return {
        "window_hours": hours,
        "total_events": total_events,
        "open_alerts": open_alerts,
        "severity": severity,
        "top_sources": top_sources,
        "agents": agents,
        "timeline": timeline,
    }


def _aware(value):
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
