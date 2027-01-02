from sqlalchemy import create_engine

from instance.core.integration_packages import IntegrationPackage

from . import instances, mock_policy, storage
from .collector import collect, publish_staged
from .processors import apply_embedded_resources


def initialize(database_url: str) -> None:
    engine = create_engine(database_url)
    try:
        storage.initialize_storage(engine)
    finally:
        engine.dispose()


PACKAGE = IntegrationPackage(
    id="vcfa", collect=collect, publish_staged=publish_staged, instances=instances,
    initialize=initialize, source_identity=storage.collection_source_identity,
    test_saved_connection=instances.test_saved_connection, instance_alerts=instances.instance_alerts,
    mock_credential_policy=mock_policy.allows_credentials,
    instance_defaults=instances.form_defaults,
    full_child_coverage={"resource": "deployment", "request": "deployment"},
    apply_embedded_children=apply_embedded_resources,
)
