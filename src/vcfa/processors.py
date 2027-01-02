"""VCFA document transformations and deployment dependency handling."""

from urllib.parse import unquote, urlsplit

from sqlalchemy import exists, select, update
from sqlalchemy.orm import Session, aliased

from instance.core.integration_imports import ImportDefinition, ImportVariant
from instance.src.db.integration_objects import deleted_document

from .inventory import upsert_objects
from .models import VcfaObjectDB

_BATCH_SIZE = 500
_FINISHED_REQUEST_STATUSES = {"SUCCESSFUL", "FAILED"}


def missing_deleted_parent(definition: ImportDefinition, variant: ImportVariant, parent: dict) -> bool:
    return (
        urlsplit(definition.path).path == "/deployment/api/deployments/{parent_id}/requests"
        and definition.parent is not None
        and urlsplit(definition.parent.path).path == "/deployment/api/deployments"
        and variant.query.get("deleted") == "true" and parent.get("deleted") is True
    )


def vro_attributes(item: dict) -> dict:
    attributes = item.get("attributes")
    if not isinstance(attributes, list):
        raise ValueError("A vRO inventory link must contain attributes")
    result = dict(item)
    names = set()
    for attribute in attributes:
        if not isinstance(attribute, dict) or not isinstance(attribute.get("name"), str):
            raise ValueError("Invalid vRO inventory attribute")
        name = attribute["name"]
        if name in names:
            raise ValueError("Duplicate vRO inventory attribute")
        names.add(name)
        if "value" in attribute:
            result[name] = attribute["value"]
    return result


def vro_href_id(item: dict) -> dict | None:
    """Extract a vRO object's identity, ignoring links to the collection itself."""
    href = item.get("href")
    if not isinstance(href, str):
        raise ValueError("A vRO inventory link must contain an href")
    segments = [segment for segment in urlsplit(href).path.split("/") if segment]
    if "api" not in segments:
        raise ValueError("A vRO inventory link must point to the vRO API")
    remaining = segments[segments.index("api") + 1:]
    if len(remaining) < 2:
        return None
    identity = unquote(remaining[-1])
    if "id" in item and item["id"] != identity:
        raise ValueError("The vRO link identity does not match its href")
    return {**item, "id": identity}


def mark_deleted_resources(session: Session, instance_id: str) -> int:
    deployment = aliased(VcfaObjectDB)
    deleted_deployment = exists(select(1).where(
        deployment.instance_id == VcfaObjectDB.instance_id,
        deployment.object_type == "deployment",
        deployment.object_id == VcfaObjectDB.data["deployment"]["id"].as_string(),
        deployment.data["deleted"].as_boolean().is_(True),
    ))
    return session.execute(
        update(VcfaObjectDB).where(
            VcfaObjectDB.instance_id == instance_id,
            VcfaObjectDB.object_type == "resource",
            VcfaObjectDB.data["deleted"].as_boolean().is_(False),
            deleted_deployment,
        ).values(data=deleted_document(session, VcfaObjectDB.data))
    ).rowcount


def apply_embedded_resources(
    session: Session, *, instance_id: str, child_type: str, parent_type: str, parent_ids: list[str],
) -> set[str]:
    """Merge expanded deployment resources, keeping fields omitted by the embedded form."""
    if child_type != "resource" or parent_type != "deployment":
        return set()
    covered: set[str] = set()
    seen: set[str] = set()
    for offset in range(0, len(parent_ids), _BATCH_SIZE):
        deployments = session.execute(select(VcfaObjectDB.object_id, VcfaObjectDB.data).where(
            VcfaObjectDB.instance_id == instance_id,
            VcfaObjectDB.object_type == "deployment",
            VcfaObjectDB.object_id.in_(parent_ids[offset:offset + _BATCH_SIZE]),
        )).all()
        embedded: dict[str, tuple[str, dict, dict]] = {}
        for deployment_id, deployment in deployments:
            resources = deployment.get("resources")
            if not isinstance(resources, list):
                continue
            covered.add(deployment_id)
            if deployment.get("deleted") is True:
                continue
            for item in resources:
                identity = item.get("id") if isinstance(item, dict) else None
                if not isinstance(identity, str) or not identity.strip():
                    raise ValueError("An embedded resource must have a non-empty id")
                if identity in seen:
                    raise ValueError("A resource is embedded in several deployments")
                seen.add(identity)
                embedded[identity] = (deployment_id, item, deployment)
        identities = sorted(embedded)
        stored: dict[str, dict] = {}
        for start in range(0, len(identities), _BATCH_SIZE):
            stored.update(session.execute(select(VcfaObjectDB.object_id, VcfaObjectDB.data).where(
                VcfaObjectDB.instance_id == instance_id,
                VcfaObjectDB.object_type == "resource",
                VcfaObjectDB.object_id.in_(identities[start:start + _BATCH_SIZE]),
            )).tuples().all())
        documents = []
        for identity in identities:
            deployment_id, item, deployment = embedded[identity]
            current = stored.get(identity)
            if current is None:
                current = {key: deployment[key] for key in ("orgId", "project") if key in deployment}
            document = {**current, **item}
            linked = document.get("deployment")
            if not isinstance(linked, dict) or linked.get("id") != deployment_id:
                document["deployment"] = {"id": deployment_id}
            documents.append((identity, document))
        upsert_objects(
            session, instance_id=instance_id, object_type="resource",
            objects=documents, version_field="createdAt",
        )
    return covered


def deleted_deployment_last_request(session: Session, instance_id: str, deployment_id: str) -> list[dict]:
    """Recover a deleted deployment's last request while retaining its stored details."""
    deployment = session.get(VcfaObjectDB, (instance_id, "deployment", deployment_id))
    last = deployment.data.get("lastRequest") if deployment is not None else None
    if not isinstance(last, dict) or last.get("deploymentId") != deployment_id:
        return []
    identity = last.get("id")
    if not isinstance(identity, str) or not identity.strip():
        return []
    stored = session.get(VcfaObjectDB, (instance_id, "request", identity))
    document = {**(stored.data if stored is not None else {}), **last}
    if "cancelable" in document and document.get("status") in _FINISHED_REQUEST_STATUSES:
        document["cancelable"] = False
    return [document]
