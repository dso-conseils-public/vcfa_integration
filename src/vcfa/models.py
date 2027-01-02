from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from instance.src.db.integration_objects import IntegrationObjectMixin
from instance.src.db.models import Base


class VcfaCredentialsDB(Base):
    __tablename__ = "vcfa_credentials"
    __table_args__ = (
        CheckConstraint("integration_type = 'vcfa'", name="ck_vcfa_credentials_type"),
        CheckConstraint("reminder_days BETWEEN 1 AND 365", name="ck_vcfa_credentials_reminder_days"),
        ForeignKeyConstraint(
            ["integration_type", "instance_id"], ["integrations.integration_type", "integrations.id"],
            ondelete="CASCADE", onupdate="CASCADE",
        ),
    )

    instance_id: Mapped[str] = mapped_column(String, primary_key=True)
    integration_type: Mapped[str] = mapped_column(String, nullable=False, default="vcfa")
    organization: Mapped[str] = mapped_column(String, nullable=False)
    refresh_token: Mapped[str] = mapped_column(String, nullable=False)
    identity_revision: Mapped[str] = mapped_column(String(32), nullable=False)
    token_supplied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reminder_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)


class VcfaTokenReservationDB(Base):
    __tablename__ = "vcfa_token_reservations"

    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    instance_id: Mapped[str] = mapped_column(
        String, ForeignKey("vcfa_credentials.instance_id", ondelete="CASCADE", onupdate="CASCADE"),
        nullable=False,
    )


class VcfaObjectDB(IntegrationObjectMixin, Base):
    __tablename__ = "vcfa_objects"


for model in (VcfaCredentialsDB, VcfaTokenReservationDB, VcfaObjectDB):
    model.__table__.info["oap_external_package"] = "vcfa"
