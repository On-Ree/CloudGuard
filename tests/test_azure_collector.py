from types import SimpleNamespace

import pytest

from cloudguard.collectors.azure import AzureCollector

SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000000"

STORAGE_ACCOUNT_ID = (
    "/subscriptions/"
    f"{SUBSCRIPTION_ID}/resourceGroups/rg-cloudguard/"
    "providers/Microsoft.Storage/storageAccounts/cgstorage001"
)


class FakeStorageAccounts:
    """Provide a predictable storage-account listing for collector tests."""

    def __init__(self, accounts):
        self.accounts = accounts
        self.list_called = False

    def list(self):
        self.list_called = True
        return iter(self.accounts)


class FakeStorageClient:
    """Provide the storage_accounts operation group used by the collector."""

    def __init__(self, accounts):
        self.storage_accounts = FakeStorageAccounts(accounts)


def create_storage_account(**overrides):
    """Create a representative Azure Storage account SDK response."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=True,
        services=SimpleNamespace(
            blob=SimpleNamespace(
                enabled=True,
                key_type="Account",
            ),
            file=SimpleNamespace(
                enabled=True,
                key_type="Account",
            ),
            queue=None,
            table=None,
        ),
    )

    account = {
        "id": STORAGE_ACCOUNT_ID,
        "name": "cgstorage001",
        "kind": "StorageV2",
        "location": "eastus",
        "tags": {
            "Environment": "test",
            "Project": "CloudGuard",
        },
        "allow_blob_public_access": False,
        "public_network_access": "Disabled",
        "network_rule_set": SimpleNamespace(
            default_action="Deny",
            bypass="None",
        ),
        "minimum_tls_version": "TLS1_2",
        "enable_https_traffic_only": True,
        "encryption": encryption,
    }

    account.update(overrides)

    return SimpleNamespace(**account)


def test_collect_normalizes_storage_account_configuration():
    """Verify Azure account properties map into the shared resource model."""

    account = create_storage_account()
    storage_client = FakeStorageClient([account])

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=storage_client,
    )

    resources = collector.collect()

    assert storage_client.storage_accounts.list_called is True
    assert len(resources) == 1

    resource = resources[0]

    assert resource.id == STORAGE_ACCOUNT_ID
    assert resource.provider == "azure"
    assert resource.resource_type == "azure_storage_account"
    assert resource.name == "cgstorage001"
    assert resource.region == "eastus"

    assert resource.tags == {
        "Environment": "test",
        "Project": "CloudGuard",
    }

    assert resource.properties == {
        "account_kind": "StorageV2",
        "allow_blob_public_access": False,
        "public_network_access": "Disabled",
        "network_default_action": "Deny",
        "network_bypass": "None",
        "network_rule_set_status": "available",
        "minimum_tls_version": "TLS1_2",
        "minimum_tls_version_status": "available",
        "supports_https_traffic_only": True,
        "encryption": {
            "key_source": "Microsoft.Storage",
            "require_infrastructure_encryption": True,
            "services": {
                "blob": {
                    "enabled": True,
                    "key_type": "Account",
                },
                "file": {
                    "enabled": True,
                    "key_type": "Account",
                },
            },
        },
        "encryption_collection_status": "available",
    }


@pytest.mark.parametrize("https_only", [True, False, None])
def test_collector_preserves_https_only_setting(https_only):
    """Preserve true, false, and unknown HTTPS-only SDK values."""

    account = create_storage_account(enable_https_traffic_only=https_only)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["supports_https_traffic_only"] is https_only


def test_collect_returns_empty_list_when_subscription_has_no_accounts():
    """Verify an empty subscription produces no resources."""

    storage_client = FakeStorageClient([])

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=storage_client,
    )

    assert collector.collect() == []
    assert storage_client.storage_accounts.list_called is True


@pytest.mark.parametrize("subscription_id", [None, "", "   "])
def test_collector_requires_explicit_subscription_id(subscription_id):
    """Prevent accidental collection against an unspecified subscription."""

    with pytest.raises(ValueError, match="subscription ID is required"):
        AzureCollector(
            subscription_id=subscription_id,
            storage_client=FakeStorageClient([]),
        )


def test_collector_preserves_missing_configuration_as_unknown():
    """Do not silently convert missing SDK properties into secure settings."""

    account = create_storage_account(
        location=None,
        tags=None,
        allow_blob_public_access=None,
        public_network_access=None,
        network_rule_set=None,
        minimum_tls_version=None,
        enable_https_traffic_only=None,
        encryption=None,
    )

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.region == "unknown"
    assert resource.tags == {}

    assert resource.properties["allow_blob_public_access"] is None
    assert resource.properties["public_network_access"] is None
    assert resource.properties["network_default_action"] is None
    assert resource.properties["network_rule_set_status"] == "unavailable"
    assert resource.properties["minimum_tls_version"] is None
    assert resource.properties["minimum_tls_version_status"] == "not_configured"
    assert resource.properties["supports_https_traffic_only"] is None
    assert resource.properties["encryption"] is None
    assert resource.properties["encryption_collection_status"] == "unavailable"


def test_collector_rejects_storage_account_without_resource_id():
    """Do not create an invented resource identifier for malformed evidence."""

    account = create_storage_account(id=None)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    with pytest.raises(ValueError, match="without a valid resource ID"):
        collector.collect()


def test_collector_rejects_storage_account_without_name():
    """Do not create a resource with an invalid display name."""

    account = create_storage_account(name=None)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    with pytest.raises(ValueError, match="has no valid name"):
        collector.collect()


def test_encryption_evidence_is_partial_when_key_source_is_missing():
    """Missing key source must not be interpreted as disabled encryption."""

    encryption = SimpleNamespace(
        key_source=None,
        require_infrastructure_encryption=True,
        services=SimpleNamespace(
            blob=SimpleNamespace(enabled=True, key_type="Account"),
            file=SimpleNamespace(enabled=True, key_type="Account"),
            queue=None,
            table=None,
        ),
    )

    account = create_storage_account(encryption=encryption)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"
    assert resource.properties["encryption"]["key_source"] is None
    assert resource.properties["encryption"]["services"]["blob"]["enabled"] is True


def test_encryption_evidence_is_partial_when_service_properties_are_missing():
    """Missing service properties must remain unknown."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=None,
        services=SimpleNamespace(
            blob=SimpleNamespace(enabled=None, key_type="Account"),
            file=SimpleNamespace(enabled=True, key_type="Account"),
            queue=None,
            table=None,
        ),
    )

    account = create_storage_account(encryption=encryption)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"
    assert resource.properties["encryption"]["services"]["blob"]["enabled"] is None
    assert (
        resource.properties["encryption"]["require_infrastructure_encryption"] is None
    )


def test_encryption_evidence_is_partial_when_services_object_is_missing():
    """A missing services object must not be reported as complete evidence."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=True,
        services=None,
    )

    account = create_storage_account(encryption=encryption)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"
    assert resource.properties["encryption"]["services"] == {}


def test_missing_optional_infrastructure_setting_does_not_invalidate_evidence():
    """Infrastructure encryption is optional and its absence is not a failure."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=None,
        services=SimpleNamespace(
            blob=SimpleNamespace(enabled=True, key_type="Account"),
            file=SimpleNamespace(enabled=True, key_type="Account"),
            queue=None,
            table=None,
        ),
    )

    account = create_storage_account(encryption=encryption)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "available"
    assert (
        resource.properties["encryption"]["require_infrastructure_encryption"] is None
    )


def test_encryption_evidence_is_partial_when_no_services_are_returned():
    """An empty services object must not count as complete evidence."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=True,
        services=SimpleNamespace(
            blob=None,
            file=None,
            queue=None,
            table=None,
        ),
    )

    account = create_storage_account(encryption=encryption)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"
    assert resource.properties["encryption"]["services"] == {}


@pytest.mark.parametrize(
    ("account_kind", "required_services"),
    [
        ("StorageV2", {"blob", "file"}),
        ("Storage", {"blob", "file"}),
        ("FileStorage", {"file"}),
        ("BlockBlobStorage", {"blob"}),
        ("BlobStorage", {"blob"}),
    ],
)
def test_encryption_evidence_uses_account_kind_requirements(
    account_kind,
    required_services,
):
    """Only the services required by the account kind determine completeness."""

    available_services = {
        "blob": SimpleNamespace(enabled=True, key_type="Account"),
        "file": SimpleNamespace(enabled=True, key_type="Account"),
        "queue": None,
        "table": None,
    }

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=None,
        services=SimpleNamespace(**available_services),
    )

    account = create_storage_account(
        kind=account_kind,
        encryption=encryption,
    )

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["account_kind"] == account_kind
    assert resource.properties["encryption_collection_status"] == "available"

    assert required_services.issubset(resource.properties["encryption"]["services"])


@pytest.mark.parametrize(
    ("account_kind", "services"),
    [
        (
            "StorageV2",
            {
                "blob": SimpleNamespace(enabled=True, key_type="Account"),
                "file": None,
                "queue": None,
                "table": None,
            },
        ),
        (
            "Storage",
            {
                "blob": None,
                "file": SimpleNamespace(enabled=True, key_type="Account"),
                "queue": None,
                "table": None,
            },
        ),
        (
            "FileStorage",
            {
                "blob": None,
                "file": None,
                "queue": None,
                "table": None,
            },
        ),
        (
            "BlockBlobStorage",
            {
                "blob": None,
                "file": None,
                "queue": None,
                "table": None,
            },
        ),
        (
            "BlobStorage",
            {
                "blob": None,
                "file": SimpleNamespace(enabled=True, key_type="Account"),
                "queue": None,
                "table": None,
            },
        ),
    ],
)
def test_encryption_evidence_is_partial_when_required_service_is_missing(
    account_kind,
    services,
):
    """A missing required service must not produce complete evidence."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=True,
        services=SimpleNamespace(**services),
    )

    account = create_storage_account(
        kind=account_kind,
        encryption=encryption,
    )

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"


@pytest.mark.parametrize("account_kind", [None, "", "UnknownStorageKind"])
def test_encryption_evidence_is_partial_when_account_kind_is_unknown(
    account_kind,
):
    """Unknown account kinds must not be assigned assumed service requirements."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=True,
        services=SimpleNamespace(
            blob=SimpleNamespace(enabled=True, key_type="Account"),
            file=SimpleNamespace(enabled=True, key_type="Account"),
            queue=None,
            table=None,
        ),
    )

    account = create_storage_account(
        kind=account_kind,
        encryption=encryption,
    )

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"


@pytest.mark.parametrize(
    "incomplete_service",
    [
        SimpleNamespace(enabled=None, key_type="Account"),
        SimpleNamespace(enabled=True, key_type=None),
        SimpleNamespace(enabled=None, key_type=None),
    ],
)
def test_incomplete_optional_service_makes_encryption_evidence_partial(
    incomplete_service,
):
    """Returned optional services must also contain complete evidence."""

    encryption = SimpleNamespace(
        key_source="Microsoft.Storage",
        require_infrastructure_encryption=True,
        services=SimpleNamespace(
            blob=SimpleNamespace(enabled=True, key_type="Account"),
            file=SimpleNamespace(enabled=True, key_type="Account"),
            queue=incomplete_service,
            table=None,
        ),
    )

    account = create_storage_account(encryption=encryption)

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "partial"


def test_account_kind_matching_is_case_insensitive():
    """String casing differences must not change required service assessment."""

    account = create_storage_account(kind="storagev2")

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resource = collector.collect()[0]

    assert resource.properties["encryption_collection_status"] == "available"
