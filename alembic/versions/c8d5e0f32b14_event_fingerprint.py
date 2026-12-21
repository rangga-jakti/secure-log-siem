"""event fingerprint for ingestion deduplication

Revision ID: c8d5e0f32b14
Revises: b7c4d9e21a03
Create Date: 2026-12-21
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c8d5e0f32b14"
down_revision: Union[str, Sequence[str], None] = "b7c4d9e21a03"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("events", sa.Column("fingerprint", sa.String(length=64), nullable=True))
    op.create_index("ix_events_fingerprint", "events", ["fingerprint"])


def downgrade() -> None:
    op.drop_index("ix_events_fingerprint", table_name="events")
    op.drop_column("events", "fingerprint")
