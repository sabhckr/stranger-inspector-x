"""endpoint agents: key-based agent identity, enrollment code ownership, agent jobs

Revision ID: 0003
Revises: 0002
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

_AGENT_COLS = (
    ("project_id", sa.String(40)), ("public_key", sa.String(100)), ("hostname", sa.String(255)),
    ("platform", sa.String(100)), ("os_version", sa.String(200)), ("agent_version", sa.String(40)),
    ("last_ip", sa.String(64)),
)


def upgrade() -> None:
    with op.batch_alter_table("agents") as b:
        b.alter_column("credential_hash", existing_type=sa.String(128), nullable=True)
        for name, typ in _AGENT_COLS:
            b.add_column(sa.Column(name, typ, nullable=True))
        b.add_column(sa.Column("capabilities", sa.JSON(), nullable=False, server_default="[]"))
        b.add_column(sa.Column("consent", sa.JSON(), nullable=False, server_default="{}"))
        b.create_foreign_key("fk_agents_project", "projects", ["project_id"], ["id"])
        b.create_index("ix_agents_project_id", ["project_id"])
    with op.batch_alter_table("enrollment_codes") as b:
        b.add_column(sa.Column("project_id", sa.String(40), nullable=True))
        b.add_column(sa.Column("endpoint_id", sa.String(40), nullable=True))
        b.add_column(sa.Column("agent_id", sa.String(40), nullable=True))
        b.add_column(sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True))
        b.create_foreign_key("fk_enrollment_codes_project", "projects", ["project_id"], ["id"])
        b.create_foreign_key("fk_enrollment_codes_endpoint", "endpoints", ["endpoint_id"], ["id"])
        b.create_foreign_key("fk_enrollment_codes_agent", "agents", ["agent_id"], ["id"])
        b.create_index("ix_enrollment_codes_project_id", ["project_id"])
    op.create_table(
        "agent_jobs",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("agent_id", sa.String(40), sa.ForeignKey("agents.id"), nullable=False),
        sa.Column("endpoint_id", sa.String(40), sa.ForeignKey("endpoints.id"), nullable=False),
        sa.Column("project_id", sa.String(40), sa.ForeignKey("projects.id"), nullable=True),
        sa.Column("op", sa.String(40), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("requested_by", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.JSON(), nullable=True),
        sa.Column("evidence_id", sa.String(80), sa.ForeignKey("evidence.id"), nullable=True),
    )
    op.create_index("ix_agent_jobs_agent_id", "agent_jobs", ["agent_id"])
    op.create_index("ix_agent_jobs_endpoint_id", "agent_jobs", ["endpoint_id"])


def downgrade() -> None:
    op.drop_index("ix_agent_jobs_endpoint_id", "agent_jobs")
    op.drop_index("ix_agent_jobs_agent_id", "agent_jobs")
    op.drop_table("agent_jobs")
    with op.batch_alter_table("enrollment_codes") as b:
        b.drop_index("ix_enrollment_codes_project_id")
        for fk in ("fk_enrollment_codes_agent", "fk_enrollment_codes_endpoint",
                   "fk_enrollment_codes_project"):
            b.drop_constraint(fk, type_="foreignkey")
        for col in ("cancelled_at", "agent_id", "endpoint_id", "project_id"):
            b.drop_column(col)
    with op.batch_alter_table("agents") as b:
        b.drop_index("ix_agents_project_id")
        b.drop_constraint("fk_agents_project", type_="foreignkey")
        for col in ("consent", "capabilities", *(n for n, _ in reversed(_AGENT_COLS))):
            b.drop_column(col)
        b.alter_column("credential_hash", existing_type=sa.String(128), nullable=False)
