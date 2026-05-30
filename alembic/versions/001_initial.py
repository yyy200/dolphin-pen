"""Initial schema — create scan_sessions, findings, exploit_attempts tables.

Revision ID: 001_initial
Revises:
Create Date: 2026-05-30
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# ---------------------------------------------------------------------------
# Alembic revision metadata
# ---------------------------------------------------------------------------
revision: str = "001_initial"
down_revision: None = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create all three core tables."""
    op.create_table(
        "scan_sessions",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("target", sa.String(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("session_id", sa.String(), nullable=False),
        sa.Column("module", sa.String(), nullable=False),
        sa.Column("title", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("cvss", sa.Float(), nullable=False),
        sa.Column("description", sa.String(), nullable=False),
        sa.Column("evidence", sa.String(), nullable=False),
        sa.Column("exploited", sa.Boolean(), nullable=False),
        sa.Column("safe_to_auto", sa.Boolean(), nullable=False),
        sa.Column("remediation", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(["session_id"], ["scan_sessions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "exploit_attempts",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("finding_id", sa.String(), nullable=False),
        sa.Column("exploit_class", sa.String(), nullable=False),
        sa.Column("outcome", sa.String(), nullable=False),
        sa.Column("output", sa.String(), nullable=False),
        sa.Column("timestamp", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"]),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    """Drop all three core tables in reverse dependency order."""
    op.drop_table("exploit_attempts")
    op.drop_table("findings")
    op.drop_table("scan_sessions")
