"""browser extension capture: extension tokens, browser session columns

Revision ID: 0002
Revises: 0001
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "extension_tokens",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("project_id", sa.String(40), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("endpoint_id", sa.String(40), sa.ForeignKey("endpoints.id"), nullable=True),
        sa.Column("label", sa.String(100), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_extension_tokens_project_id", "extension_tokens", ["project_id"])
    with op.batch_alter_table("browser_sessions") as b:
        b.add_column(sa.Column("project_id", sa.String(40), nullable=True))
        b.add_column(sa.Column("token_id", sa.String(40), nullable=True))
        b.add_column(sa.Column("origin", sa.String(300), nullable=True))
        b.add_column(sa.Column("user_agent", sa.String(500), nullable=True))
        b.add_column(sa.Column("status", sa.String(20), nullable=False, server_default="active"))
        b.add_column(sa.Column("counters", sa.JSON(), nullable=False, server_default="{}"))
        b.add_column(sa.Column("last_batch_seq", sa.Integer(), nullable=False, server_default="-1"))
        b.create_foreign_key("fk_browser_sessions_project", "projects", ["project_id"], ["id"])
        b.create_foreign_key("fk_browser_sessions_token", "extension_tokens", ["token_id"], ["id"])
        b.create_index("ix_browser_sessions_project_id", ["project_id"])


def downgrade() -> None:
    with op.batch_alter_table("browser_sessions") as b:
        b.drop_index("ix_browser_sessions_project_id")
        b.drop_constraint("fk_browser_sessions_token", type_="foreignkey")
        b.drop_constraint("fk_browser_sessions_project", type_="foreignkey")
        for col in ("last_batch_seq", "counters", "status", "user_agent", "origin", "token_id",
                    "project_id"):
            b.drop_column(col)
    op.drop_index("ix_extension_tokens_project_id", "extension_tokens")
    op.drop_table("extension_tokens")
