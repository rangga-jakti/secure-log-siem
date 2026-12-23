"""alert source column for host-based suppression

Revision ID: a1b2c3d4e5f6
Revises: f1a8b3c64d07
Create Date: 2026-12-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "f1a8b3c64d07"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("source", sa.String(length=128), nullable=True))
    op.create_index("ix_alerts_source", "alerts", ["source"])
    op.create_index(
        "ix_alerts_rule_source_created",
        "alerts",
        ["rule_name", "source", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_alerts_rule_source_created", table_name="alerts")
    op.drop_index("ix_alerts_source", table_name="alerts")
    op.drop_column("alerts", "source")
