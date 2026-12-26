import pytest

from cloudguard.collectors.azure import AzureCollector

SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000000"
STORAGE_ACCOUNT_ID = (
    f"/subscriptions/{SUBSCRIPTION_ID}"
    "/resourceGroups/cloudguard-tests"
    "/providers/Microsoft.Storage/storageAccounts/cgstorage001"
)


class FakeStorageAccounts:
    def __init__(self, accounts):
        self.accounts = accounts

    def list(self):
        return iter(self.accounts)


class FakeStorageClient:
    def __init__(self, accounts):
        self.storage_accounts = FakeStorageAccounts(accounts)


def test_collector_normalizes_real_azure_sdk_encryption_models():
    models = pytest.importorskip("azure.mgmt.storage.models")

    account = models.StorageAccount(
        id=STORAGE_ACCOUNT_ID,
        name="cgstorage001",
        kind="StorageV2",
        location="eastus",
        enable_https_traffic_only=True,
        encryption=models.Encryption(
            key_source="Microsoft.Storage",
            require_infrastructure_encryption=True,
            services=models.EncryptionServices(
                blob=models.EncryptionService(
                    enabled=True,
                    key_type="Account",
                ),
                file=models.EncryptionService(
                    enabled=True,
                    key_type="Account",
                ),
            ),
        ),
    )

    collector = AzureCollector(
        subscription_id=SUBSCRIPTION_ID,
        storage_client=FakeStorageClient([account]),
    )

    resources = collector.collect()

    assert len(resources) == 1

    resource = resources[0]
    encryption = resource.properties["encryption"]

    assert resource.properties["account_kind"] == "StorageV2"
    assert resource.properties["supports_https_traffic_only"] is True
    assert encryption["key_source"] == "Microsoft.Storage"
    assert encryption["services"]["blob"]["enabled"] is True
    assert encryption["services"]["blob"]["key_type"] == "Account"
    assert encryption["services"]["file"]["enabled"] is True
    assert encryption["services"]["file"]["key_type"] == "Account"
