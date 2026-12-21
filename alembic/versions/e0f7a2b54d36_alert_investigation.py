"""alert investigation workflow and notes

Revision ID: e0f7a2b54d36
Revises: d9e6f1a43c25
Create Date: 2026-12-21
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e0f7a2b54d36"
down_revision: Union[str, Sequence[str], None] = "d9e6f1a43c25"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column("status", sa.String(length=32), server_default="new", nullable=False),
    )
    op.create_index("ix_alerts_status", "alerts", ["status"])
    op.add_column("alerts", sa.Column("assignee", sa.String(length=128), nullable=True))
    op.add_column("alerts", sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "alert_notes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("author", sa.String(length=128), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_notes_alert_id", "alert_notes", ["alert_id"])


def downgrade() -> None:
    op.drop_index("ix_alert_notes_alert_id", table_name="alert_notes")
    op.drop_table("alert_notes")
    op.drop_column("alerts", "closed_at")
    op.drop_column("alerts", "acknowledged_at")
    op.drop_column("alerts", "assignee")
    op.drop_index("ix_alerts_status", table_name="alerts")
    op.drop_column("alerts", "status")
