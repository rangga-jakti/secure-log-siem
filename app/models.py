import enum
from datetime import datetime, timezone

from sqlalchemy import (
    Column, Integer, String, DateTime, Float, ForeignKey, Text, Boolean, Enum,
    BigInteger,
    Index,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Severity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    hashed_password = Column(String(128), nullable=False)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Event(Base):
    """
    A single raw security/log event as reported by an agent
    (e.g. windows-security-monitor, a firewall, an app's auth layer).
    Kept intentionally generic so any log source can be normalized into it.
    """
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String(128), index=True, nullable=False)       # e.g. "host-01", "edge-firewall"
    event_type = Column(String(64), index=True, nullable=False)    # e.g. "login_failed", "port_scan", "process_start"
    source_ip = Column(String(45), index=True, nullable=True)      # IPv4/IPv6
    destination_port = Column(Integer, nullable=True)
    username = Column(String(128), nullable=True)                  # subject of the event, if applicable
    message = Column(Text, nullable=True)
    raw_payload = Column(Text, nullable=True)                      # original JSON, for forensics
    fingerprint = Column(String(64), index=True, nullable=True)    # sha256 of canonical event, for dedup
    destination_ip = Column(String(45), index=True, nullable=True)
    bytes_out = Column(BigInteger, nullable=True)
    country = Column(String(2), nullable=True)                     # ISO country code, if known
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    occurred_at = Column(DateTime(timezone=True), nullable=True)    # sender clock, if provided
    received_at = Column(DateTime(timezone=True), default=utcnow, index=True)

    alerts = relationship("Alert", back_populates="triggering_event")

    # The rule engine always filters by event type + source IP + time
    # window; one composite index serves both the brute-force count and
    # the port-scan distinct-port check.
    __table_args__ = (
        Index(
            "ix_events_type_ip_received_port",
            "event_type",
            "source_ip",
            "received_at",
            "destination_port",
        ),
        Index("ix_events_user_type_received", "username", "event_type", "received_at"),
        Index("ix_events_source_received", "source", "received_at"),
    )


class Alert(Base):
    """
    Produced by the detection layer (rules and/or anomaly model) when
    one or more events cross a threshold or look statistically unusual.
    """
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    rule_name = Column(String(128), nullable=False)
    severity = Column(Enum(Severity), default=Severity.medium, nullable=False)
    description = Column(Text, nullable=False)
    # Host/agent that reported the triggering event. Host-based rules
    # (mass file change, privilege escalation) often have no source_ip,
    # and suppression keys on this column for those instead.
    source = Column(String(128), index=True, nullable=True)
    source_ip = Column(String(45), index=True, nullable=True)
    resolved = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)

    triggering_event_id = Column(Integer, ForeignKey("events.id"), nullable=True)
    mitre_technique_id = Column(String(16), nullable=True)         # e.g. "T1110"
    mitre_technique_name = Column(String(128), nullable=True)      # e.g. "Brute Force"
    status = Column(String(32), default="new", index=True, nullable=False)
    assignee = Column(String(128), nullable=True)
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_alerts_rule_ip_created", "rule_name", "source_ip", "created_at"),
        Index("ix_alerts_rule_source_created", "rule_name", "source", "created_at"),
        Index("ix_alerts_severity_created", "severity", "created_at"),
    )

    notes = relationship("AlertNote", back_populates="alert", cascade="all, delete-orphan")
    triggering_event = relationship("Event", back_populates="alerts")


class AlertNote(Base):
    """Investigation note attached to an alert by an analyst."""
    __tablename__ = "alert_notes"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), index=True, nullable=False)
    author = Column(String(128), nullable=False)
    body = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)

    alert = relationship("Alert", back_populates="notes")
