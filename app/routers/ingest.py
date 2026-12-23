import json
from typing import List, Union

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import models, schemas, auth
from app.config import settings
from app.database import get_db
from app.detection.rules import run_rules
from app.ingestion import event_fingerprint, is_duplicate, parse_syslog
from app.rate_limit import rate_limit_ingest
from app.webhooks import send_alert_webhooks

router = APIRouter(prefix="/ingest", tags=["ingest"])


def _store_events(db: Session, events_in: List[schemas.EventIn]) -> schemas.IngestResult:
    """
    Store events, run the rule engine on each, and commit once.

    Identical events re-sent inside the dedup window are counted as
    duplicates and skipped, so an agent retrying a batch does not create
    duplicate events or duplicate alerts. Rules run synchronously before
    the response, so an alert is guaranteed to exist by the time the
    caller gets a 201; at real production log volume this is the first
    thing to move to a queue (see README scaling notes).
    """
    if len(events_in) > settings.ingest_max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Batch too large: max {settings.ingest_max_batch_size} events",
        )

    alert_ids: list[int] = []
    accepted = 0
    duplicates = 0
    seen_in_batch: set[str] = set()
    for event_in in events_in:
        fingerprint = event_fingerprint(event_in)
        if fingerprint in seen_in_batch or is_duplicate(db, fingerprint):
            duplicates += 1
            continue
        seen_in_batch.add(fingerprint)

        event = models.Event(
            source=event_in.source,
            event_type=event_in.event_type,
            source_ip=event_in.source_ip,
            destination_port=event_in.destination_port,
            username=event_in.username,
            message=event_in.message,
            raw_payload=(
                json.dumps(event_in.raw_payload) if event_in.raw_payload else None
            ),
            fingerprint=fingerprint,
            destination_ip=event_in.destination_ip,
            bytes_out=event_in.bytes_out,
            country=event_in.country.upper() if event_in.country else None,
            latitude=event_in.latitude,
            longitude=event_in.longitude,
            occurred_at=event_in.occurred_at,
        )
        db.add(event)
        db.flush()  # assigns event.id without committing, needed for FK + rules

        for alert in run_rules(db, event):
            db.add(alert)
            db.flush()
            alert_ids.append(alert.id)
        accepted += 1

    db.commit()
    if alert_ids:
        new_alerts = (
            db.query(models.Alert).filter(models.Alert.id.in_(alert_ids)).all()
        )
        send_alert_webhooks(new_alerts)
    return schemas.IngestResult(
        accepted=accepted,
        duplicates=duplicates,
        alerts_triggered=len(alert_ids),
        alert_ids=alert_ids,
    )


@router.post("", response_model=schemas.IngestResult, status_code=status.HTTP_201_CREATED)
def ingest_events(
    payload: Union[schemas.EventIn, List[schemas.EventIn]],
    db: Session = Depends(get_db),
    _: None = Depends(auth.verify_ingest_key),
    _rate: None = Depends(rate_limit_ingest),
):
    """Accept one JSON event or a batch list from a log-shipping agent."""
    events_in = payload if isinstance(payload, list) else [payload]
    return _store_events(db, events_in)


@router.post(
    "/syslog", response_model=schemas.IngestResult, status_code=status.HTTP_201_CREATED
)
async def ingest_syslog(
    request: Request,
    db: Session = Depends(get_db),
    _: None = Depends(auth.verify_ingest_key),
    _rate: None = Depends(rate_limit_ingest),
):
    """
    Accept RFC 5424 / RFC 3164 syslog lines as text/plain, one per line.

    Lines that do not parse are rejected with 422 naming the line number,
    rather than silently dropped, so a misconfigured sender finds out.
    Recognized auth messages are promoted to typed events (login_failed,
    login_success, privilege_escalation) for the rule engine.
    """
    raw_body = await request.body()
    # The batch cap only applies after parsing, so bound the raw body
    # first: a syslog batch is lines of text, 1 MiB is already generous.
    if len(raw_body) > 1_048_576:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Syslog body too large: max 1048576 bytes",
        )
    body = raw_body.decode("utf-8", errors="replace")
    events_in: List[schemas.EventIn] = []
    for number, line in enumerate(body.splitlines(), start=1):
        if not line.strip():
            continue
        parsed = parse_syslog(line)
        if parsed is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Line {number} is not valid RFC 5424 or RFC 3164 syslog",
            )
        events_in.append(parsed)
    if not events_in:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="No syslog lines in request body",
        )
    return _store_events(db, events_in)
