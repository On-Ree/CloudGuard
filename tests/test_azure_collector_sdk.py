"""Encryption evidence tests using the real Azure SDK client and models.

Only the HTTP layer is replaced with canned responses, so nothing reaches Azure.
"""

import json
from types import SimpleNamespace

import pytest

pytest.importorskip("azure.mgmt.storage")

import requests
from azure.core.credentials import AccessToken
from azure.core.pipeline.transport import RequestsTransport
from azure.mgmt.storage import StorageManagementClient

from cloudguard.collectors.azure import AzureCollector

SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000000"
KEY_SOURCE = "Microsoft.Storage"

ACCOUNT_KEY = {"enabled": True, "keyType": "Account"}
SERVICE_KEY = {"enabled": True, "keyType": "Service"}
NO_ENABLED = {"keyType": "Account"}
NO_KEY_TYPE = {"enabled": True}

BLOB = {"blob": ACCOUNT_KEY}
FILE = {"file": ACCOUNT_KEY}
BLOB_AND_FILE = {**BLOB, **FILE}
QUEUE = {"queue": SERVICE_KEY}

ALL_KINDS = (
    "StorageV2",
    "Storage",
    "FileStorage",
    "BlockBlobStorage",
    "BlobStorage",
)


class CannedAdapter(requests.adapters.BaseAdapter):
    """Answer every request with the same JSON body."""

    def __init__(self, body):
        super().__init__()
        self.body = body

    def send(self, request, **kwargs):
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        response.headers["Content-Type"] = "application/json"
        response._content = json.dumps(self.body).encode()
        response._content_consumed = True
        # azure-core expects the underlying transport object to exist.
        response.raw = SimpleNamespace()
        return response

    def close(self):
        pass


class FakeCredential:
    def get_token(self, *scopes, **kwargs):
        return AccessToken("not-a-real-token", 4102444800)


def collect_properties(encryption, kind="StorageV2"):
    """Collect one ARM-shaped account and return its normalized properties."""

    account = {
        "id": (
            f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/rg/providers/"
            "Microsoft.Storage/storageAccounts/cgstorage001"
        ),
        "name": "cgstorage001",
        "location": "eastus",
        "properties": {},
    }

    if kind is not None:
        account["kind"] = kind

    if encryption is not None:
        account["properties"]["encryption"] = encryption

    session = requests.Session()
    session.mount("https://", CannedAdapter({"value": [account]}))

    client = StorageManagementClient(
        FakeCredential(),
        SUBSCRIPTION_ID,
        transport=RequestsTransport(session=session),
    )
    collector = AzureCollector(SUBSCRIPTION_ID, storage_client=client)

    return collector.collect()[0].properties


def assert_status(services, kind, expected):
    properties = collect_properties(
        {"keySource": KEY_SOURCE, "services": services},
        kind=kind,
    )

    assert properties["account_kind"] == (kind or None)
    assert properties["encryption_collection_status"] == expected
    assert set(properties["encryption"]["services"]) == set(services)


@pytest.mark.parametrize(
    ("kind", "services"),
    [
        ("StorageV2", BLOB_AND_FILE),
        ("Storage", BLOB_AND_FILE),
        ("FileStorage", FILE),
        ("BlockBlobStorage", BLOB),
        ("BlobStorage", BLOB),
        # Azure's recorded responses carry both entries for these kinds too.
        ("FileStorage", BLOB_AND_FILE),
        ("BlockBlobStorage", BLOB_AND_FILE),
        ("BlobStorage", BLOB_AND_FILE),
    ],
)
def test_required_services_present_is_available(kind, services):
    assert_status(services, kind, "available")


@pytest.mark.parametrize(
    ("kind", "services"),
    [
        ("StorageV2", BLOB),
        ("StorageV2", FILE),
        ("Storage", BLOB),
        ("Storage", FILE),
        ("FileStorage", BLOB),
        ("BlockBlobStorage", FILE),
        ("BlobStorage", FILE),
    ],
)
def test_missing_required_service_is_partial(kind, services):
    assert_status(services, kind, "partial")


@pytest.mark.parametrize("kind", ALL_KINDS)
def test_queue_only_is_partial(kind):
    assert_status(QUEUE, kind, "partial")


@pytest.mark.parametrize("kind", [None, "", "FutureStorageKind"])
def test_missing_or_unknown_kind_is_partial(kind):
    assert_status(BLOB_AND_FILE, kind, "partial")


def test_missing_key_source_is_partial():
    properties = collect_properties({"services": BLOB_AND_FILE})

    assert properties["encryption"]["key_source"] is None
    assert properties["encryption_collection_status"] == "partial"


def test_missing_services_object_is_partial():
    properties = collect_properties({"keySource": KEY_SOURCE})

    assert properties["encryption"]["services"] == {}
    assert properties["encryption_collection_status"] == "partial"


@pytest.mark.parametrize(
    ("service", "evidence", "unknown_field"),
    [
        ("blob", NO_ENABLED, "enabled"),
        ("blob", NO_KEY_TYPE, "key_type"),
        ("file", NO_ENABLED, "enabled"),
        ("file", NO_KEY_TYPE, "key_type"),
        ("queue", NO_ENABLED, "enabled"),
        ("queue", NO_KEY_TYPE, "key_type"),
        ("table", NO_ENABLED, "enabled"),
        ("table", NO_KEY_TYPE, "key_type"),
    ],
)
def test_incomplete_service_evidence_is_partial_and_stays_unknown(
    service, evidence, unknown_field
):
    services = {**BLOB_AND_FILE, service: evidence}

    properties = collect_properties({"keySource": KEY_SOURCE, "services": services})

    assert properties["encryption"]["services"][service][unknown_field] is None
    assert properties["encryption_collection_status"] == "partial"


@pytest.mark.parametrize(
    "optional",
    [QUEUE, {"table": SERVICE_KEY}, {**QUEUE, "table": ACCOUNT_KEY}],
    ids=["queue", "table", "queue-and-table"],
)
def test_complete_optional_services_are_available(optional):
    assert_status({**BLOB_AND_FILE, **optional}, "StorageV2", "available")


@pytest.mark.parametrize("value", [None, True, False])
def test_infrastructure_encryption_stays_optional(value):
    encryption = {"keySource": KEY_SOURCE, "services": BLOB_AND_FILE}

    if value is not None:
        encryption["requireInfrastructureEncryption"] = value

    properties = collect_properties(encryption)

    assert properties["encryption"]["require_infrastructure_encryption"] is value
    assert properties["encryption_collection_status"] == "available"


def test_missing_encryption_block_is_unavailable():
    properties = collect_properties(None)

    assert properties["encryption"] is None
    assert properties["encryption_collection_status"] == "unavailable"
