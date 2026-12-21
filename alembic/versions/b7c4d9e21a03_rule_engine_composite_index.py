"""composite index for rule-engine lookups

Revision ID: b7c4d9e21a03
Revises: 623b80f68dce
Create Date: 2026-12-21

The brute-force and port-scan rules always filter events by event_type,
source_ip, and a received_at window (plus destination_port for the
distinct-port check). One composite index serves both queries.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "b7c4d9e21a03"
down_revision: Union[str, Sequence[str], None] = "623b80f68dce"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_index(
        "ix_events_type_ip_received_port",
        "events",
        ["event_type", "source_ip", "received_at", "destination_port"],
    )


def downgrade() -> None:
    op.drop_index("ix_events_type_ip_received_port", table_name="events")
