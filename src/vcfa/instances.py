import os
from datetime import datetime, timedelta, timezone
from math import ceil
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import delete as sql_delete, select
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from instance.src.db.integration_objects import lock_integration_instance
from instance.src.db.models import IntegrationDB
from instance.core.integration_packages import InstanceFormDefaults
from instance.core.mock_credentials import get_mock_credentials
from instance.core.runtime_mode import locked_mock_url

from . import secrets, storage
from .models import VcfaCredentialsDB, VcfaObjectDB
from .oauth import VcfaAuthenticationError, _token_url


def _remaining_days(credential: VcfaCredentialsDB) -> int:
    deadline = credential.token_supplied_at.astimezone(timezone.utc) + timedelta(days=credential.reminder_days)
    return ceil((deadline - datetime.now(timezone.utc)) / timedelta(days=1))


def _alerts(credential: VcfaCredentialsDB) -> list[str]:
    if _remaining_days(credential) <= 0:
        return ["Le délai de rappel du token est atteint : vérifiez ou remplacez le refresh token."]
    return []


def _view(row: IntegrationDB, credential: VcfaCredentialsDB) -> dict[str, object]:
    remaining = _remaining_days(credential)
    return {
        "account_key": row.id, "name": row.name, "server": row.server,
        "organization": credential.organization, "reminder_days": str(credential.reminder_days),
        "status_message": f"Rappel du token dans {remaining} jour(s)." if remaining > 0 else "Rappel du token à traiter.",
        "alerts": _alerts(credential),
    }


def form_defaults(session: Session, instance_id: str | None) -> InstanceFormDefaults:
    values = {"reminder_days": "90"}
    server = locked_mock_url()
    if server is None:
        return InstanceFormDefaults(values=values)
    credential = session.get(VcfaCredentialsDB, instance_id) if instance_id else None
    if instance_id and credential is None:
        raise HTTPException(404, "Instance VCFA introuvable.")
    values.update(
        server=server,
        organization=credential.organization if credential else os.environ.get("MOCK_VCFA_ORGANIZATION", "vcfa"),
        refresh_token=secrets.decrypt_refresh_token(credential.refresh_token)
        if credential else get_mock_credentials()["refresh_token"],
    )
    return InstanceFormDefaults(values=values, managed_fields=("server", "organization", "refresh_token"))


def instance_alerts(session: Session, instance: IntegrationDB) -> list[str]:
    credential = session.get(VcfaCredentialsDB, instance.id)
    if credential is None:
        raise RuntimeError(f"VCFA credentials are missing for instance {instance.id}")
    return _alerts(credential)


def list_instances(session: Session) -> list[dict[str, object]]:
    rows = session.scalars(
        select(IntegrationDB).where(IntegrationDB.integration_type == "vcfa").order_by(IntegrationDB.name)
    )
    result = []
    for row in rows:
        credential = session.get(VcfaCredentialsDB, row.id)
        if credential is None:
            raise RuntimeError(f"VCFA credentials are missing for instance {row.id}")
        result.append(_view(row, credential))
    return result


def test_connection(values: dict[str, str]) -> str:
    raise HTTPException(409, "Enregistrez l'instance avant de tester son token rotatif.")


def test_saved_connection(session: Session, instance_id: str) -> str:
    if session.get(IntegrationDB, ("vcfa", instance_id)) is None:
        raise HTTPException(404, "Instance VCFA introuvable.")
    bind = session.get_bind()
    engine = bind.engine if isinstance(bind, Connection) else bind
    if not isinstance(engine, Engine):
        raise RuntimeError("VCFA requires an engine for an independent token transaction")
    try:
        storage.get_access_token(engine, instance_id)
    except VcfaAuthenticationError as error:
        raise HTTPException(400, f"Connexion VCFA impossible : {error}.") from error
    return instance_id


def save(session: Session, values: dict[str, str], instance_id: str | None) -> dict[str, object]:
    try:
        _token_url(values["server"], values["organization"])
        reminder_days = int(values["reminder_days"])
        if not 1 <= reminder_days <= 365:
            raise ValueError("Invalid reminder interval")
    except ValueError as error:
        raise HTTPException(422, "Serveur ou organisation VCFA invalide, ou délai de rappel hors limites (1 à 365 jours).") from error
    identity = instance_id or uuid4().hex
    lock_integration_instance(session, integration_type="vcfa", instance_id=identity)
    row = session.get(IntegrationDB, ("vcfa", identity))
    if instance_id is not None and row is None:
        raise HTTPException(404, "Instance VCFA introuvable.")
    if instance_id is not None and locked_mock_url() is not None:
        credential = session.scalar(select(VcfaCredentialsDB).where(
            VcfaCredentialsDB.instance_id == identity,
        ).with_for_update().execution_options(populate_existing=True))
        if credential is None:
            raise RuntimeError(f"VCFA credentials are missing for instance {identity}")
        values = {**values, "refresh_token": secrets.decrypt_refresh_token(credential.refresh_token)}
    try:
        server_changed = row is not None and row.server != values["server"].rstrip("/")
        if row is None:
            row = IntegrationDB(integration_type="vcfa", id=identity, name=values["name"], server=values["server"])
            session.add(row)
            session.flush()
        storage.save_credentials(
            session, instance_id=identity, organization=values["organization"],
            refresh_token=values["refresh_token"], reminder_days=reminder_days,
        )
        if server_changed:
            credential = session.get(VcfaCredentialsDB, identity)
            if credential is None:
                raise RuntimeError(f"VCFA credentials are missing for instance {identity}")
            credential.identity_revision = uuid4().hex
        row.name, row.server = values["name"], values["server"].rstrip("/")
        # Database checks run first: the exchange may consume a rotating token.
        session.flush()
        storage.verify_connection(
            session, instance_id=identity, server=row.server,
            organization=values["organization"], refresh_token=values["refresh_token"],
        )
        session.commit()
    except storage.SharedRefreshTokenError as error:
        session.rollback()
        raise HTTPException(409, "Ce refresh token est déjà utilisé par une autre instance VCFA.") from error
    except IntegrityError as error:
        session.rollback()
        raise HTTPException(409, "Ce nom d'instance VCFA est déjà utilisé.") from error
    except VcfaAuthenticationError as error:
        session.rollback()
        raise HTTPException(400, f"Connexion VCFA impossible : {error}.") from error
    credential = session.get(VcfaCredentialsDB, identity)
    if credential is None:
        raise RuntimeError(f"VCFA credentials are missing for instance {identity}")
    return _view(row, credential)


def delete_instance(session: Session, instance_id: str) -> None:
    lock_integration_instance(session, integration_type="vcfa", instance_id=instance_id)
    row = session.get(IntegrationDB, ("vcfa", instance_id))
    if row is None:
        raise HTTPException(404, "Instance VCFA introuvable.")
    session.execute(sql_delete(VcfaObjectDB).where(VcfaObjectDB.instance_id == instance_id))
    session.delete(row)
    session.commit()


delete = delete_instance
