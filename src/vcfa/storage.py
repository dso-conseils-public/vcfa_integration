"""Versioned VCFA storage and serialized refresh-token exchanges."""

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from instance.core.integration_packages import CollectionSourceIdentity
from instance.src.db.models import IntegrationDB

from . import secrets
from .models import VcfaCredentialsDB, VcfaTokenReservationDB
from .oauth import exchange_refresh_token, validate_organization


def initialize_storage(engine: Engine) -> None:
    if engine.dialect.name != "postgresql":
        raise RuntimeError("VCFA storage requires PostgreSQL")
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    secrets.clear_key_cache()
    with engine.begin() as connection:
        connection.execute(text("SELECT pg_advisory_xact_lock(hashtext('oap-vcfa-storage-init'))"))
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        secrets.initialize_key(connection)
        with Session(bind=connection) as session:
            credentials = session.scalars(select(VcfaCredentialsDB).with_for_update()).all()
            for credential in credentials:
                token = secrets.decrypt_refresh_token(credential.refresh_token)
                _reserve_token(session, credential.instance_id, token)
    secrets.clear_key_cache()


class SharedRefreshTokenError(ValueError):
    pass


def _reserve_token(session: Session, instance_id: str, token: str) -> str:
    fingerprint = secrets.token_fingerprint(token)
    statement = insert(VcfaTokenReservationDB).values(
        fingerprint=fingerprint, instance_id=instance_id,
    ).on_conflict_do_nothing(index_elements=["fingerprint"])
    session.execute(statement)
    owner = session.scalar(select(VcfaTokenReservationDB.instance_id).where(
        VcfaTokenReservationDB.fingerprint == fingerprint,
    ))
    if owner != instance_id:
        raise SharedRefreshTokenError("A refresh token cannot be shared between VCFA instances")
    return fingerprint


def _retain_tokens(session: Session, instance_id: str, fingerprints: set[str]) -> None:
    session.execute(delete(VcfaTokenReservationDB).where(
        VcfaTokenReservationDB.instance_id == instance_id,
        VcfaTokenReservationDB.fingerprint.not_in(fingerprints),
    ))


def save_credentials(
    session: Session, *, instance_id: str, organization: str, refresh_token: str,
    reminder_days: int = 90,
) -> None:
    validate_organization(organization)
    if type(reminder_days) is not int or not 1 <= reminder_days <= 365:
        raise ValueError("Reminder interval must be between 1 and 365 days")
    if not isinstance(refresh_token, str) or not refresh_token.strip():
        raise ValueError("A VCFA refresh token is required")
    credential = session.scalar(
        select(VcfaCredentialsDB).where(VcfaCredentialsDB.instance_id == instance_id)
        .with_for_update().execution_options(populate_existing=True)
    )
    replaced = credential is None or secrets.decrypt_refresh_token(credential.refresh_token) != refresh_token
    if credential is None:
        credential = VcfaCredentialsDB(instance_id=instance_id, integration_type="vcfa")
        session.add(credential)
    if replaced or credential.organization != organization:
        credential.identity_revision = uuid4().hex
    credential.organization = organization
    credential.refresh_token = secrets.encrypt_refresh_token(refresh_token)
    if replaced:
        credential.token_supplied_at = datetime.now(timezone.utc)
    credential.reminder_days = reminder_days
    session.flush()
    fingerprint = _reserve_token(session, instance_id, refresh_token)
    if replaced:
        _retain_tokens(session, instance_id, {fingerprint})


def verify_connection(
    session: Session, *, instance_id: str, server: str, organization: str, refresh_token: str,
) -> None:
    tokens = exchange_refresh_token(server, organization, refresh_token)
    if tokens.refresh_token is None:
        return
    credential = session.get(VcfaCredentialsDB, instance_id)
    if credential is None:
        raise RuntimeError(f"VCFA credentials are missing for instance {instance_id}")
    fingerprints = {
        _reserve_token(session, instance_id, refresh_token),
        _reserve_token(session, instance_id, tokens.refresh_token),
    }
    credential.refresh_token = secrets.encrypt_refresh_token(tokens.refresh_token)
    _retain_tokens(session, instance_id, fingerprints)


def collection_source_identity(session: Session, instance: IntegrationDB) -> CollectionSourceIdentity:
    credential = session.get(VcfaCredentialsDB, instance.id)
    if credential is None:
        raise RuntimeError(f"VCFA credentials are missing for instance {instance.id}")
    return CollectionSourceIdentity(
        scope=(credential.organization, credential.identity_revision),
        credentials=(credential.identity_revision,),
    )


def get_access_token(engine: Engine, instance_id: str) -> str:
    if engine.dialect.name != "postgresql":
        raise RuntimeError("VCFA token exchange requires PostgreSQL")
    with Session(engine) as session, session.begin():
        credential = session.scalar(
            select(VcfaCredentialsDB)
            .where(VcfaCredentialsDB.instance_id == instance_id)
            .with_for_update()
        )
        instance = session.get(IntegrationDB, ("vcfa", instance_id))
        if credential is None or instance is None:
            raise RuntimeError(f"VCFA credentials are missing for instance {instance_id}")
        current_token = secrets.decrypt_refresh_token(credential.refresh_token)
        tokens = exchange_refresh_token(instance.server, credential.organization, current_token)
        fingerprints = {_reserve_token(session, instance_id, current_token)}
        if tokens.refresh_token is not None:
            fingerprints.add(_reserve_token(session, instance_id, tokens.refresh_token))
            credential.refresh_token = secrets.encrypt_refresh_token(tokens.refresh_token)
        _retain_tokens(session, instance_id, fingerprints)
        access_token = tokens.access_token
    return access_token
