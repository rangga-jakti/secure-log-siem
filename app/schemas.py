import json
from datetime import datetime
from typing import Optional, List

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import Severity


# ---------- Auth ----------

class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    is_admin: bool


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


# ---------- Events ----------

class EventIn(BaseModel):
    """What a log-shipping agent sends to POST /ingest."""
    source: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=64)
    source_ip: Optional[str] = Field(default=None, max_length=45)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    username: Optional[str] = Field(default=None, min_length=1, max_length=128)
    # Bounded so one oversized event cannot bloat storage or slow the
    # rule queries that scan message text.
    message: Optional[str] = Field(default=None, max_length=10_000)
    raw_payload: Optional[dict] = None
    destination_ip: Optional[str] = Field(default=None, max_length=45)
    bytes_out: Optional[int] = Field(default=None, ge=0)
    country: Optional[str] = Field(default=None, min_length=2, max_length=2)
    latitude: Optional[float] = Field(default=None, ge=-90, le=90)
    longitude: Optional[float] = Field(default=None, ge=-180, le=180)
    occurred_at: Optional[datetime] = None

    @field_validator("raw_payload")
    @classmethod
    def raw_payload_must_be_bounded(cls, value):
        if value is not None and len(json.dumps(value, default=str)) > 65_536:
            raise ValueError("raw_payload is too large (max 65536 bytes as JSON)")
        return value


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    source: str
    event_type: str
    source_ip: Optional[str]
    destination_port: Optional[int]
    username: Optional[str]
    message: Optional[str]
    received_at: datetime


class IngestResult(BaseModel):
    accepted: int
    duplicates: int = 0
    alerts_triggered: int
    alert_ids: List[int] = []


# ---------- Alerts ----------

class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    rule_name: str
    severity: Severity
    description: str
    source: Optional[str] = None
    source_ip: Optional[str]
    resolved: bool
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    status: str = "new"
    assignee: Optional[str] = None
    acknowledged_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    created_at: datetime
    triggering_event_id: Optional[int]


class AlertUpdate(BaseModel):
    status: Optional[str] = Field(
        default=None,
        pattern="^(new|acknowledged|investigating|resolved|closed)$",
    )
    assignee: Optional[str] = Field(default=None, min_length=1, max_length=128)


class AlertNoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)

    @field_validator("body")
    @classmethod
    def body_must_not_be_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("body must not be blank")
        return value


class AlertNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    alert_id: int
    author: str
    body: str
    created_at: datetime
