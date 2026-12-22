"""SOC query indexes for stats, suppression, and travel checks

Revision ID: f1a8b3c64d07
Revises: e0f7a2b54d36
Create Date: 2026-12-23
"""
from typing import Sequence, Union

from alembic import op

revision: str = "f1a8b3c64d07"
down_revision: Union[str, Sequence[str], None] = "e0f7a2b54d36"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index(
        "ix_events_user_type_received",
        "events",
        ["username", "event_type", "received_at"],
    )
    op.create_index("ix_events_source_received", "events", ["source", "received_at"])
    op.create_index(
        "ix_alerts_rule_ip_created",
        "alerts",
        ["rule_name", "source_ip", "created_at"],
    )
    op.create_index(
        "ix_alerts_severity_created", "alerts", ["severity", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_alerts_severity_created", table_name="alerts")
    op.drop_index("ix_alerts_rule_ip_created", table_name="alerts")
    op.drop_index("ix_events_source_received", table_name="events")
    op.drop_index("ix_events_user_type_received", table_name="events")
