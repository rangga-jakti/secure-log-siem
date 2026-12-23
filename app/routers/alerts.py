from datetime import datetime, timezone
from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app import models, schemas, auth
from app.database import get_db
from app.detection.anomaly import scan_for_anomalies

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=List[schemas.AlertOut])
def list_alerts(
    resolved: Optional[bool] = None,
    status_filter: Optional[str] = Query(
        default=None,
        alias="status",
        pattern="^(new|acknowledged|investigating|resolved|closed)$",
    ),
    severity: Optional[models.Severity] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: models.User = Depends(auth.get_current_user),
):
    query = db.query(models.Alert)
    if resolved is not None:
        query = query.filter(models.Alert.resolved == resolved)
    if status_filter is not None:
        query = query.filter(models.Alert.status == status_filter)
    if severity is not None:
        query = query.filter(models.Alert.severity == severity)
    return (
        query.order_by(models.Alert.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.patch("/{alert_id}/resolve", response_model=schemas.AlertOut)
def resolve_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    _user: models.User = Depends(auth.get_current_user),
):
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert.resolved = True
    alert.status = "resolved"
    if alert.closed_at is None:
        alert.closed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/scan-anomalies", response_model=List[schemas.AlertOut])
def trigger_anomaly_scan(
    lookback_hours: int = Query(default=24, ge=1, le=168),
    db: Session = Depends(get_db),
    _admin: models.User = Depends(auth.require_admin),
):
    """
    Admin-only: runs the IsolationForest batch scan on demand. In production
    this would also run on a schedule (cron / Celery beat), exposing it as
    an endpoint too makes it demoable and testable without waiting for a timer.
    """
    new_alerts = scan_for_anomalies(db, lookback_hours=lookback_hours)
    for alert in new_alerts:
        db.add(alert)
    db.commit()
    for alert in new_alerts:
        db.refresh(alert)
    return new_alerts


def _get_alert_or_404(db: Session, alert_id: int) -> models.Alert:
    alert = db.query(models.Alert).filter(models.Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


@router.get("/{alert_id}", response_model=schemas.AlertOut)
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    _user: models.User = Depends(auth.get_current_user),
):
    return _get_alert_or_404(db, alert_id)


@router.patch("/{alert_id}", response_model=schemas.AlertOut)
def update_alert(
    alert_id: int,
    payload: schemas.AlertUpdate,
    db: Session = Depends(get_db),
    user: models.User = Depends(auth.get_current_user),
):
    """
    Investigation workflow: acknowledge, assign, investigate, resolve, close.
    Status and the legacy resolved flag are kept in sync.
    """

    alert = _get_alert_or_404(db, alert_id)
    if payload.assignee is not None:
        alert.assignee = payload.assignee
    if payload.status is not None:
        alert.status = payload.status
        now = datetime.now(timezone.utc)
        if payload.status == "acknowledged" and alert.acknowledged_at is None:
            alert.acknowledged_at = now
            if not alert.assignee:
                alert.assignee = user.username
        if payload.status in ("resolved", "closed"):
            alert.resolved = True
            alert.closed_at = now
        else:
            alert.resolved = False
            alert.closed_at = None
    db.commit()
    db.refresh(alert)
    return alert


@router.post(
    "/{alert_id}/notes",
    response_model=schemas.AlertNoteOut,
    status_code=status.HTTP_201_CREATED,
)
def add_alert_note(
    alert_id: int,
    payload: schemas.AlertNoteIn,
    db: Session = Depends(get_db),
    user: models.User = Depends(auth.get_current_user),
):
    alert = _get_alert_or_404(db, alert_id)
    note = models.AlertNote(
        alert_id=alert.id, author=user.username, body=payload.body
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


@router.get("/{alert_id}/notes", response_model=List[schemas.AlertNoteOut])
def list_alert_notes(
    alert_id: int,
    db: Session = Depends(get_db),
    _user: models.User = Depends(auth.get_current_user),
):
    _get_alert_or_404(db, alert_id)
    return (
        db.query(models.AlertNote)
        .filter(models.AlertNote.alert_id == alert_id)
        .order_by(models.AlertNote.created_at.asc())
        .all()
    )
