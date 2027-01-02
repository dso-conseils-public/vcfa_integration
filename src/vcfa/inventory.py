"""VCFA inventory normalization and version-aware storage."""

import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Annotated

from pydantic import (
    AfterValidator, AwareDatetime, BaseModel, ConfigDict, PlainSerializer, TypeAdapter, field_validator,
)
from sqlalchemy import and_, case, false, or_, true
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from instance.core.integration_imports import FIELD_NAME
from instance.src.db.integration_objects import DELETION_OBSERVED_FIELD, deleted_document

from .models import VcfaObjectDB

_UPSERT_BATCH_SIZE = 500
_IDENTITY_COLUMNS = ("instance_id", "object_type", "object_id")
_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")

UTCDate = Annotated[
    AwareDatetime,
    AfterValidator(lambda value: value.astimezone(timezone.utc)),
    PlainSerializer(
        lambda value: value.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        return_type=str,
        when_used="json",
    ),
]
_UTC_DATE = TypeAdapter(UTCDate)


def _require_iso_timestamp(value):
    if value is not None:
        if not isinstance(value, str):
            raise ValueError("A date must be an ISO 8601 string")
        if _DATE_ONLY.match(value):
            value = f"{value}T00:00:00Z"
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("A date must be an ISO 8601 timestamp") from exc
    return value


def _utc_timestamp(value: object) -> str:
    return _UTC_DATE.dump_python(_UTC_DATE.validate_python(_require_iso_timestamp(value)), mode="json")


class VcfaDocument(BaseModel):
    model_config = ConfigDict(extra="allow")

    createdAt: UTCDate | None = None
    lastUpdatedAt: UTCDate | None = None
    updatedAt: UTCDate | None = None
    leaseExpireAt: UTCDate | None = None

    @field_validator("createdAt", "lastUpdatedAt", "updatedAt", "leaseExpireAt", mode="before")
    @classmethod
    def require_iso_timestamp(cls, value):
        return _require_iso_timestamp(value)


def upsert_custom_objects(
    session: Session, *, instance_id: str, object_type: str,
    objects: Iterable[tuple[str, Mapping[str, object]]],
) -> int:
    """Store custom response documents unchanged; the caller owns the transaction."""
    if (not isinstance(instance_id, str) or not instance_id.strip()
            or not isinstance(object_type, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", object_type)):
        raise ValueError("A custom import requires a valid integration and object type")
    rows = []
    seen = set()
    for object_id, document in objects:
        if not isinstance(object_id, str) or not object_id.strip() or object_id in seen:
            raise ValueError("Each custom object must have a distinct non-empty identity")
        if not isinstance(document, Mapping) or not all(isinstance(key, str) for key in document):
            raise ValueError("Each imported document must be a string-keyed object")
        seen.add(object_id)
        rows.append({"instance_id": instance_id, "object_type": object_type,
                     "object_id": object_id, "data": dict(document)})
    if not rows:
        return 0
    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        insert = postgresql_insert
    elif dialect == "sqlite":
        insert = sqlite_insert
    else:
        raise RuntimeError(f"Unsupported database dialect for object storage: {dialect}")
    count = 0
    for offset in range(0, len(rows), _UPSERT_BATCH_SIZE):
        statement = insert(VcfaObjectDB).values(rows[offset:offset + _UPSERT_BATCH_SIZE])
        result = session.execute(statement.on_conflict_do_update(
            index_elements=[getattr(VcfaObjectDB, column) for column in _IDENTITY_COLUMNS],
            set_={"data": statement.excluded.data},
        ))
        count += result.rowcount
    return count


def upsert_objects(
    session: Session, *, instance_id: str, object_type: str,
    objects: Iterable[tuple[str, Mapping[str, object]]],
    deleted: bool | None = None, version_field: str | None = None,
) -> int:
    """Store VCFA documents without committing; only newer versions restore deployments."""
    if deleted is not None and not isinstance(deleted, bool):
        raise ValueError("deleted must be a boolean")
    if version_field is not None and (
        not isinstance(version_field, str) or not re.fullmatch(FIELD_NAME, version_field)
    ):
        raise ValueError("version_field must be a root field name")
    scope = {"instance_id": instance_id, "object_type": object_type}
    for field, value in scope.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} must be a non-empty string")

    rows = []
    observed_at = _utc_timestamp(datetime.now(timezone.utc).isoformat())
    seen_object_ids = set()
    for object_id, document in objects:
        if not isinstance(object_id, str) or not object_id.strip():
            raise ValueError("object_id must be a non-empty string")
        if object_id in seen_object_ids:
            raise ValueError("An import batch cannot contain duplicate external IDs")
        if not isinstance(document, Mapping) or not all(isinstance(key, str) for key in document):
            raise ValueError("Each imported document must be a string-keyed object")
        source_deleted = document.get("deleted")
        if source_deleted is not None and not isinstance(source_deleted, bool):
            raise ValueError("The document deleted field must be a boolean")
        if deleted is not None and source_deleted is not None and deleted != source_deleted:
            raise ValueError("The document deleted field conflicts with the import")
        normalized = VcfaDocument.model_validate(document).model_dump(mode="json", exclude_unset=True)
        normalized["deleted"] = deleted if deleted is not None else source_deleted is True
        normalized.pop(DELETION_OBSERVED_FIELD, None)
        if normalized["deleted"]:
            normalized[DELETION_OBSERVED_FIELD] = observed_at
        if version_field and normalized.get(version_field) is not None:
            normalized[version_field] = _utc_timestamp(normalized[version_field])
        seen_object_ids.add(object_id)
        rows.append({**scope, "object_id": object_id, "data": normalized})
    if not rows:
        return 0

    dialect = session.get_bind().dialect.name
    if dialect == "postgresql":
        insert = postgresql_insert
    elif dialect == "sqlite":
        insert = sqlite_insert
    else:
        raise RuntimeError(f"Unsupported database dialect for object storage: {dialect}")
    identity_columns = [getattr(VcfaObjectDB, column) for column in _IDENTITY_COLUMNS]
    count = 0
    for offset in range(0, len(rows), _UPSERT_BATCH_SIZE):
        statement = insert(VcfaObjectDB).values(rows[offset:offset + _UPSERT_BATCH_SIZE])
        old_data, new_data = VcfaObjectDB.data, statement.excluded.data
        old_deleted = old_data["deleted"].as_boolean()
        new_deleted = new_data["deleted"].as_boolean()
        if version_field:
            old_version = old_data[version_field].as_string()
            new_version = new_data[version_field].as_string()
            fresh = or_(old_version.is_(None), new_version.is_(None), new_version >= old_version)
            newer = and_(old_version.is_not(None), new_version.is_not(None), new_version > old_version)
        else:
            fresh, newer = true(), false()
        can_restore_deployment = or_(
            VcfaObjectDB.object_type != "deployment",
            old_deleted.is_(False),
            new_deleted.is_(True),
            newer,
        )
        stored_data = case(
            (
                and_(old_deleted.is_(True), or_(VcfaObjectDB.object_type == "resource", new_deleted.is_(True))),
                # Preserve the first deletion observation.
                deleted_document(session, new_data, old_data[DELETION_OBSERVED_FIELD].as_string()),
            ),
            else_=new_data,
        )
        result = session.execute(statement.on_conflict_do_update(
            index_elements=identity_columns, set_={"data": stored_data},
            where=and_(fresh, can_restore_deployment),
        ))
        count += result.rowcount
    return count
