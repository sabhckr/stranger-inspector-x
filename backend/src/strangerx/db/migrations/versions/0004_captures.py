"""packet capture: capture provenance/limits/analysis, attributable flows, packet-to-flow links

Revision ID: 0004
Revises: 0003
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("captures") as b:
        b.add_column(sa.Column("project_id", sa.String(40), nullable=True))
        b.add_column(sa.Column("source", sa.String(20), nullable=False, server_default="live"))
        b.add_column(sa.Column("label", sa.String(200), nullable=True))
        b.alter_column("capture_filter", existing_type=sa.String(500), type_=sa.String(2000))
        b.add_column(sa.Column("request", sa.JSON(), nullable=False, server_default="{}"))
        b.add_column(sa.Column("analysis_status", sa.String(20), nullable=False,
                               server_default="pending"))
        b.add_column(sa.Column("file_info", sa.JSON(), nullable=False, server_default="{}"))
        b.add_column(sa.Column("byte_count", sa.Integer(), nullable=True))
        b.add_column(sa.Column("summary", sa.JSON(), nullable=False, server_default="{}"))
        b.add_column(sa.Column("error", sa.JSON(), nullable=True))
        b.add_column(sa.Column("requested_by", sa.String(100), nullable=False,
                               server_default="operator"))
        b.create_foreign_key("fk_captures_project", "projects", ["project_id"], ["id"])
        b.create_index("ix_captures_project_id", ["project_id"])
    op.create_table(
        "capture_flows",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("capture_id", sa.String(40), sa.ForeignKey("captures.id"), nullable=False),
        sa.Column("transport", sa.String(10), nullable=False),
        sa.Column("client", sa.String(64), nullable=False),
        sa.Column("client_port", sa.Integer(), nullable=True),
        sa.Column("server", sa.String(64), nullable=False),
        sa.Column("server_port", sa.Integer(), nullable=True),
        sa.Column("app_protocol", sa.String(30), nullable=False),
        sa.Column("attribution", sa.String(30), nullable=False),
        sa.Column("scope_host", sa.String(255), nullable=True),
        sa.Column("packets", sa.Integer(), nullable=False),
        sa.Column("bytes", sa.Integer(), nullable=False),
        sa.Column("first_ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("meta", sa.JSON(), nullable=False),
    )
    op.create_index("ix_capture_flows_capture_id", "capture_flows", ["capture_id"])
    with op.batch_alter_table("packets") as b:
        b.add_column(sa.Column("flow_id", sa.String(40), nullable=True))
        b.create_index("ix_packets_flow_id", ["flow_id"])


def downgrade() -> None:
    with op.batch_alter_table("packets") as b:
        b.drop_index("ix_packets_flow_id")
        b.drop_column("flow_id")
    op.drop_index("ix_capture_flows_capture_id", "capture_flows")
    op.drop_table("capture_flows")
    with op.batch_alter_table("captures") as b:
        b.drop_index("ix_captures_project_id")
        b.drop_constraint("fk_captures_project", type_="foreignkey")
        for col in ("requested_by", "error", "summary", "byte_count", "file_info",
                    "analysis_status", "request", "label", "source", "project_id"):
            b.drop_column(col)
        b.alter_column("capture_filter", existing_type=sa.String(2000), type_=sa.String(500))
