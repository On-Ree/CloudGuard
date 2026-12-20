from cloudguard.collectors.base import BaseCollector
from cloudguard.models import CloudResource


def _string_value(value: object) -> str | None:
    """Normalize an SDK string or string-backed enum value."""

    if isinstance(value, str):
        return value.strip() or None

    enum_value = getattr(value, "value", None)

    if isinstance(enum_value, str):
        return enum_value.strip() or None

    return None


def _boolean_value(value: object) -> bool | None:
    """Return a boolean only when the SDK supplied an actual boolean."""

    return value if type(value) is bool else None


def _serialize_encryption(encryption: object) -> dict[str, object] | None:
    """Extract selected storage encryption configuration without secrets."""

    if encryption is None:
        return None

    services_object = getattr(encryption, "services", None)
    services: dict[str, dict[str, object | None]] = {}

    for service_name in ("blob", "file", "queue", "table"):
        service = getattr(services_object, service_name, None)

        if service is None:
            continue

        services[service_name] = {
            "enabled": _boolean_value(getattr(service, "enabled", None)),
            "key_type": _string_value(getattr(service, "key_type", None)),
        }

    return {
        "key_source": _string_value(getattr(encryption, "key_source", None)),
        "require_infrastructure_encryption": _boolean_value(
            getattr(encryption, "require_infrastructure_encryption", None)
        ),
        "services": services,
    }


class AzureCollector(BaseCollector):
    """Collect Azure Storage account security configuration."""

    def __init__(
        self,
        subscription_id: str,
        credential=None,
        storage_client=None,
    ):
        """Initialize the collector for one explicitly selected subscription.

        A credential and management client can be injected for testing.
        When no client is supplied, the Azure SDK dependencies are loaded
        lazily and DefaultAzureCredential is used.
        """

        if not isinstance(subscription_id, str) or not subscription_id.strip():
            raise ValueError("A valid Azure subscription ID is required.")

        self.subscription_id = subscription_id.strip()
        self.credential = credential

        if storage_client is None:
            try:
                from azure.identity import DefaultAzureCredential
                from azure.mgmt.storage import StorageManagementClient

            except ImportError as exc:
                raise RuntimeError(
                    "Azure scanning requires the optional dependencies. "
                    'Install them with: pip install -e ".[azure]"'
                ) from exc

            if self.credential is None:
                self.credential = DefaultAzureCredential()

            storage_client = StorageManagementClient(
                credential=self.credential,
                subscription_id=self.subscription_id,
            )

        self.storage_client = storage_client

    def _normalize_account(self, account) -> CloudResource:
        """Convert one Azure SDK storage account into a CloudResource."""

        resource_id = _string_value(getattr(account, "id", None))
        name = _string_value(getattr(account, "name", None))

        if resource_id is None:
            raise ValueError(
                "Azure returned a storage account without a valid resource ID."
            )

        if name is None:
            raise ValueError(
                f"Azure storage account {resource_id!r} has no valid name."
            )

        location = _string_value(getattr(account, "location", None))
        tags_value = getattr(account, "tags", None)

        tags = {}

        if isinstance(tags_value, dict):
            tags = {
                key: value
                for key, value in tags_value.items()
                if isinstance(key, str) and isinstance(value, str)
            }

        network_rule_set = getattr(account, "network_rule_set", None)
        encryption = getattr(account, "encryption", None)
        minimum_tls_version = _string_value(
            getattr(account, "minimum_tls_version", None)
        )

        properties = {
            "allow_blob_public_access": _boolean_value(
                getattr(account, "allow_blob_public_access", None)
            ),
            "public_network_access": _string_value(
                getattr(account, "public_network_access", None)
            ),
            "network_default_action": _string_value(
                getattr(network_rule_set, "default_action", None)
            ),
            "network_bypass": _string_value(getattr(network_rule_set, "bypass", None)),
            "network_rule_set_status": (
                "available" if network_rule_set is not None else "unavailable"
            ),
            "minimum_tls_version": minimum_tls_version,
            "minimum_tls_version_status": (
                "available" if minimum_tls_version is not None else "not_configured"
            ),
            "supports_https_traffic_only": _boolean_value(
                getattr(account, "supports_https_traffic_only", None)
            ),
            "encryption": _serialize_encryption(encryption),
            "encryption_collection_status": (
                "available" if encryption is not None else "unavailable"
            ),
        }

        return CloudResource(
            id=resource_id,
            provider="azure",
            resource_type="azure_storage_account",
            name=name,
            region=location or "unknown",
            properties=properties,
            tags=tags,
        )

    def collect(self) -> list[CloudResource]:
        """List storage accounts and normalize their configuration evidence."""

        accounts = self.storage_client.storage_accounts.list()

        return [self._normalize_account(account) for account in accounts]
