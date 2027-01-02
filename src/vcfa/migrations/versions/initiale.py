"""Initial schema of the VCFA package."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "initiale"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vcfa_credentials",
        sa.Column("instance_id", sa.String(), primary_key=True),
        sa.Column("integration_type", sa.String(), nullable=False),
        sa.Column("organization", sa.String(), nullable=False),
        sa.Column("refresh_token", sa.String(), nullable=False),
        sa.Column("identity_revision", sa.String(32), nullable=False),
        sa.Column("token_supplied_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reminder_days", sa.Integer(), nullable=False),
        sa.CheckConstraint("integration_type = 'vcfa'", name="ck_vcfa_credentials_type"),
        sa.CheckConstraint("reminder_days BETWEEN 1 AND 365", name="ck_vcfa_credentials_reminder_days"),
        sa.ForeignKeyConstraint(
            ["integration_type", "instance_id"], ["integrations.integration_type", "integrations.id"],
            ondelete="CASCADE", onupdate="CASCADE",
        ),
    )
    op.create_table(
        "vcfa_token_reservations",
        sa.Column("fingerprint", sa.String(64), primary_key=True),
        sa.Column("instance_id", sa.String(), nullable=False),
        sa.ForeignKeyConstraint(
            ["instance_id"], ["vcfa_credentials.instance_id"], ondelete="CASCADE", onupdate="CASCADE",
        ),
    )
    op.create_table(
        "vcfa_objects",
        sa.Column("instance_id", sa.String(), primary_key=True),
        sa.Column("object_type", sa.String(), primary_key=True),
        sa.Column("object_id", sa.String(), primary_key=True),
        sa.Column("data", JSONB(), nullable=False),
        sa.CheckConstraint("length(trim(instance_id)) > 0", name="ck_vcfa_objects_instance_nonempty"),
        sa.CheckConstraint("length(trim(object_type)) > 0", name="ck_vcfa_objects_object_type_nonempty"),
        sa.CheckConstraint("length(trim(object_id)) > 0", name="ck_vcfa_objects_object_id_nonempty"),
    )


def downgrade() -> None:
    raise RuntimeError("VCFA initial migration cannot be downgraded automatically")
