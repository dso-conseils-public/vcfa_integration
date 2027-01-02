from collections.abc import Mapping
from time import perf_counter

import requests
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session

from instance.core.api_call_stats import record_api_call
from instance.core.collection_observer import current_observer, observe_request
from instance.core.integration_imports import ImportDefinition
from instance.core.integration_packages import IntegrationInstance
from instance.core.inventory_collector import InventoryHTTPError, collect_import
from instance.src.db.models import CollectionStageDB, IntegrationDB

from .inventory import upsert_custom_objects, upsert_objects
from .processors import (
    deleted_deployment_last_request, mark_deleted_resources, missing_deleted_parent,
    vro_attributes, vro_href_id,
)
from .storage import get_access_token


def _store(
    session: Session, instance_id: str, object_type: str,
    objects: list[tuple[str, Mapping[str, object]]], deleted: bool | None,
    *, definition: ImportDefinition,
) -> int:
    if definition.custom_object_type:
        if deleted is not None:
            raise ValueError("Custom imports cannot apply a deletion policy")
        return upsert_custom_objects(
            session, instance_id=instance_id, object_type=object_type, objects=objects,
        )
    return upsert_objects(
        session, instance_id=instance_id, object_type=object_type, objects=objects,
        deleted=deleted, version_field=definition.version_field or None,
    )


def collect(session: Session, *, definition: ImportDefinition, instance: IntegrationInstance) -> dict[str, int]:
    row = session.get(IntegrationDB, ("vcfa", instance.id))
    if row is None or row.server != instance.server:
        raise RuntimeError("VCFA integration changed during collection")
    bind = session.get_bind()
    engine = bind.engine if isinstance(bind, Connection) else bind
    if not isinstance(engine, Engine):
        raise RuntimeError("VCFA requires an engine for an independent token transaction")
    bearer = get_access_token(engine, instance.id)

    def fetch(path: str, accept: str = "application/json") -> object:
        url = instance.server.rstrip("/") + path
        started = perf_counter()
        response = observe_request(lambda timeout: requests.get(
            url,
            headers={"Authorization": f"Bearer {bearer}", "Accept": accept},
            timeout=timeout, allow_redirects=False,
        ))
        content = getattr(response, "content", b"")
        record_api_call("GET", url, response.status_code, round((perf_counter() - started) * 1000),
                        len(content) if isinstance(content, (bytes, bytearray)) else 0)
        if not 200 <= response.status_code < 300:
            raise InventoryHTTPError(response.status_code)
        return response.json()

    def store(object_type, objects, deleted):
        observer = current_observer()
        if observer and observer.stage_objects:
            return observer.stage_objects(object_type, objects, deleted)
        return _store(session, instance.id, object_type, objects, deleted, definition=definition)

    return collect_import(
        definition, fetch=fetch, store=store,
        pre_processors={"vcfa_vro_attributes": vro_attributes, "vcfa_vro_href_id": vro_href_id},
        post_processors={"vcfa_mark_deleted_resources": lambda: mark_deleted_resources(
            session, instance.id,
        )},
        skip_missing_parent=lambda variant, parent: missing_deleted_parent(definition, variant, parent),
        missing_parent_documents=lambda parent_id: deleted_deployment_last_request(
            session, instance.id, parent_id,
        ),
    )


def publish_staged(
    session: Session, *, definition: ImportDefinition, instance_id: str,
    import_key: str, run_id: str,
) -> dict[str, int]:
    # Keyset pagination on object_id: bounded memory whatever the staged volume.
    count = 0
    staged = 0
    last_id = ""
    while True:
        rows = session.query(CollectionStageDB).filter(
            CollectionStageDB.run_id == run_id,
            CollectionStageDB.integration_type == "vcfa",
            CollectionStageDB.instance_id == instance_id,
            CollectionStageDB.import_key == import_key,
            CollectionStageDB.object_type == definition.object_type,
            CollectionStageDB.object_id > last_id,
        ).order_by(CollectionStageDB.object_id).limit(500).all()
        if not rows:
            break
        last_id = rows[-1].object_id
        staged += len(rows)
        by_deleted: dict[bool | None, list[tuple[str, Mapping[str, object]]]] = {}
        for row in rows:
            by_deleted.setdefault(row.deleted, []).append((row.object_id, row.data))
        count += sum(
            _store(session, instance_id, definition.object_type, objects, deleted, definition=definition)
            for deleted, objects in by_deleted.items()
        )
    return {"stored": count, "staged": staged}
