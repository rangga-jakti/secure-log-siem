"""detection fields: destination, bytes, geo, occurred_at, MITRE mapping

Revision ID: d9e6f1a43c25
Revises: c8d5e0f32b14
Create Date: 2026-12-21
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d9e6f1a43c25"
down_revision: Union[str, Sequence[str], None] = "c8d5e0f32b14"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("events", sa.Column("destination_ip", sa.String(length=45), nullable=True))
    op.create_index("ix_events_destination_ip", "events", ["destination_ip"])
    op.add_column("events", sa.Column("bytes_out", sa.BigInteger(), nullable=True))
    op.add_column("events", sa.Column("country", sa.String(length=2), nullable=True))
    op.add_column("events", sa.Column("latitude", sa.Float(), nullable=True))
    op.add_column("events", sa.Column("longitude", sa.Float(), nullable=True))
    op.add_column("events", sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("mitre_technique_id", sa.String(length=16), nullable=True))
    op.add_column("alerts", sa.Column("mitre_technique_name", sa.String(length=128), nullable=True))


def downgrade() -> None:
    op.drop_column("alerts", "mitre_technique_name")
    op.drop_column("alerts", "mitre_technique_id")
    op.drop_column("events", "occurred_at")
    op.drop_column("events", "longitude")
    op.drop_column("events", "latitude")
    op.drop_column("events", "country")
    op.drop_column("events", "bytes_out")
    op.drop_index("ix_events_destination_ip", table_name="events")
    op.drop_column("events", "destination_ip")
