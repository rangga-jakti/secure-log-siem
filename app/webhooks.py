"""
Alert webhook delivery.

New alerts are POSTed as JSON to WEBHOOK_URL when configured, signed with
HMAC-SHA256 (X-Siem-Signature: sha256=<hex>) when WEBHOOK_SECRET is set so
the receiver can verify the sender. Delivery is best-effort: a failing
webhook is logged and never blocks or fails ingestion, because losing the
event to save the notification would be exactly backwards.
"""
import hashlib
import hmac
import json
import logging

import httpx

from app import models
from app.config import settings

logger = logging.getLogger(__name__)


def alert_payload(alert: models.Alert) -> dict:
    return {
        "id": alert.id,
        "rule_name": alert.rule_name,
        "severity": alert.severity.value if alert.severity else None,
        "description": alert.description,
        "source": alert.source,
        "source_ip": alert.source_ip,
        "status": alert.status,
        "mitre_technique_id": alert.mitre_technique_id,
        "mitre_technique_name": alert.mitre_technique_name,
        "triggering_event_id": alert.triggering_event_id,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
    }


def send_alert_webhooks(alerts: list[models.Alert]) -> int:
    """Deliver alerts to the configured webhook. Returns deliveries made."""
    if not settings.webhook_url or not alerts:
        return 0
    delivered = 0
    for alert in alerts:
        body = json.dumps(alert_payload(alert)).encode("utf-8")
        headers = {"content-type": "application/json"}
        if settings.webhook_secret:
            signature = hmac.new(
                settings.webhook_secret.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
            headers["x-siem-signature"] = f"sha256={signature}"
        try:
            response = httpx.post(
                settings.webhook_url,
                content=body,
                headers=headers,
                timeout=settings.webhook_timeout_seconds,
            )
            response.raise_for_status()
            delivered += 1
        except httpx.HTTPError as exc:
            logger.warning("Alert webhook delivery failed for alert %s: %s",
                           alert.id, exc)
    return delivered
