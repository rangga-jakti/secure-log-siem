from datetime import datetime
from typing import Optional, List

from pydantic import BaseModel, ConfigDict, Field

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
    source: str = Field(max_length=128)
    event_type: str = Field(max_length=64)
    source_ip: Optional[str] = Field(default=None, max_length=45)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    username: Optional[str] = Field(default=None, max_length=128)
    message: Optional[str] = None
    raw_payload: Optional[dict] = None
    destination_ip: Optional[str] = Field(default=None, max_length=45)
    bytes_out: Optional[int] = Field(default=None, ge=0)
    country: Optional[str] = Field(default=None, min_length=2, max_length=2)
    latitude: Optional[float] = Field(default=None, ge=-90, le=90)
    longitude: Optional[float] = Field(default=None, ge=-180, le=180)
    occurred_at: Optional[datetime] = None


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
    source_ip: Optional[str]
    resolved: bool
    mitre_technique_id: Optional[str] = None
    mitre_technique_name: Optional[str] = None
    status: str = "new"
    assignee: Optional[str] = None
    created_at: datetime
    triggering_event_id: Optional[int]


class AlertUpdate(BaseModel):
    status: Optional[str] = Field(
        default=None,
        pattern="^(new|acknowledged|investigating|resolved|closed)$",
    )
    assignee: Optional[str] = Field(default=None, max_length=128)


class AlertNoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class AlertNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    alert_id: int
    author: str
    body: str
    created_at: datetime
