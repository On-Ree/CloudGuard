"""GCP collector tests using the real google-cloud-storage SDK.

Only the HTTP transport is replaced with canned responses. No credentials,
project or network access are needed.
"""

import ast
import inspect
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("google.cloud.storage")

import google.auth
import requests
from google.api_core import exceptions as api_exceptions
from google.auth import exceptions as auth_exceptions
from google.auth.credentials import AnonymousCredentials, Credentials
from google.auth.transport import requests as auth_requests
from google.auth.transport.requests import AuthorizedSession
from google.cloud import storage
from google.cloud.storage.retry import DEFAULT_RETRY

from cloudguard.collectors import gcp
from cloudguard.collectors.gcp import GCPCollector
from cloudguard.models import AssessmentStatus
from cloudguard.rules import gcp_storage
from cloudguard.scanner import scan_resources_detailed

LIST = "/storage/v1/b"
ORG_POLICY = (
    "/v2/projects/demo-project/policies/"
    "storage.publicAccessPrevention:getEffectivePolicy"
)
PROJECT_ANALYSIS = "/v1/projects/demo-project:analyzeIamPolicy"
ORGANIZATION_ANALYSIS = "/v1/organizations/123456789012:analyzeIamPolicy"
RESOURCE_MANAGER_PROJECT = "/v3/projects/123"
RESOURCE_MANAGER_FOLDER = "/v3/folders/777"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
DEFAULT_ORG_POLICY = {"spec": {"rules": [{"enforce": False}]}}
DEFAULT_IAM_ANALYSIS = {
    "fullyExplored": True,
    "mainAnalysis": {"fullyExplored": True, "analysisResults": []},
}
EMPTY_OBJECT_LIST = {"kind": "storage#objects", "items": []}
NO_RETRY = DEFAULT_RETRY.with_predicate(lambda exc: False)

IAM = {
    "kind": "storage#policy",
    "version": 1,
    "etag": "CAE=",
    "bindings": [
        {
            "role": "roles/storage.legacyBucketOwner",
            "members": ["projectOwner:demo-project"],
        }
    ],
}
BUCKET_ACL = {
    "kind": "storage#bucketAccessControls",
    "items": [{"entity": "project-owners-123", "role": "OWNER"}],
}
OBJECT_ACL = {
    "kind": "storage#objectAccessControls",
    "items": [{"entity": "allUsers", "role": "READER"}],
}


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    # Either variable would make the SDK build different request URLs.
    for name in ("STORAGE_EMULATOR_HOST", "API_ENDPOINT_OVERRIDE"):
        monkeypatch.delenv(name, raising=False)


def bucket(name="bucket-a", *, uniform=False, prevention="inherited", **extra):
    return {
        "kind": "storage#bucket",
        "id": name,
        "name": name,
        "projectNumber": "123",
        "location": "EUROPE-WEST1",
        "locationType": "region",
        "storageClass": "STANDARD",
        "iamConfiguration": {
            "publicAccessPrevention": prevention,
            "uniformBucketLevelAccess": {"enabled": uniform},
        },
        **extra,
    }


class FakeTransport(requests.adapters.BaseAdapter):
    """Serve canned responses by URL path and record every request.

    A route is a body, a ``(status, body)`` pair, an exception to raise, or a
    function of the parsed query that returns a body.
    """

    def __init__(self, routes):
        super().__init__()
        self.routes = routes
        self.requests = []
        self.timeouts = []

    def send(self, request, **kwargs):
        url = urlsplit(request.url)
        query = parse_qs(url.query)
        self.requests.append((request.method, url.path, query))
        self.timeouts.append((url.path, kwargs.get("timeout")))
        route = self.routes[url.path]

        if isinstance(route, Exception):
            raise route

        if callable(route):
            route = route(query)

        code, body = route if isinstance(route, tuple) else (200, route)
        response = requests.Response()
        response.status_code = code
        response.url, response.request = request.url, request
        response.headers["content-type"] = "application/json"
        content = body if isinstance(body, bytes) else json.dumps(body).encode()
        response._content = content
        response._content_consumed = True
        return response

    def close(self):
        pass


def routes(*buckets, **overrides):
    """Build a healthy set of routes, then apply per-source overrides."""

    table = {
        LIST: {"items": list(buckets)},
        ORG_POLICY: overrides.get("project_policy", DEFAULT_ORG_POLICY),
        PROJECT_ANALYSIS: overrides.get("iam_analysis", DEFAULT_IAM_ANALYSIS),
    }

    for item in buckets:
        base = f"{LIST}/{item.get('name')}"
        table[f"{base}/iam"] = overrides.get("iam", IAM)
        table[f"{base}/acl"] = overrides.get("acl", BUCKET_ACL)
        table[f"{base}/defaultObjectAcl"] = overrides.get("default_acl", OBJECT_ACL)
        table[f"{base}/o"] = overrides.get("object_acls", EMPTY_OBJECT_LIST)

    return table


def make_collector(
    table,
    session=None,
    project="demo-project",
    retry=NO_RETRY,
    organization_id=None,
):
    if session is None:
        session = requests.Session()
        # The SDK reads this attribute, which a plain Session does not define.
        session.is_mtls = False

    table.setdefault(ORG_POLICY, DEFAULT_ORG_POLICY)
    table.setdefault(PROJECT_ANALYSIS, DEFAULT_IAM_ANALYSIS)
    if organization_id is not None:
        table.setdefault(ORGANIZATION_ANALYSIS, DEFAULT_IAM_ANALYSIS)
        table.setdefault(
            RESOURCE_MANAGER_PROJECT,
            {
                "name": "projects/123",
                "projectId": project,
                "parent": f"organizations/{organization_id}",
            },
        )
    transport = FakeTransport(table)
    session.mount("https://", transport)
    client = storage.Client(
        project="client-default-project",
        credentials=AnonymousCredentials(),
        _http=session,
    )
    collector = GCPCollector(
        project,
        storage_client=client,
        session=session,
        retry=retry,
        organization_id=organization_id,
    )
    return collector, transport


def collect_one(item=None, *, organization_id=None, **overrides):
    item = item or bucket()
    collector, _ = make_collector(
        routes(item, **overrides), organization_id=organization_id
    )
    [resource] = collector.collect()
    return resource


# Discovery and resource shape


def test_resource_shape_and_metadata():
    item = bucket(
        labels={"environment": "test"},
        versioning={"enabled": True},
        encryption={"defaultKmsKeyName": "projects/p/locations/l/keyRings/r/k"},
    )
    resource = collect_one(item)

    assert resource.id == "//storage.googleapis.com/projects/_/buckets/bucket-a"
    assert resource.provider == "gcp"
    assert resource.resource_type == "gcp_storage_bucket"
    assert resource.name == "bucket-a"
    assert resource.region == "EUROPE-WEST1"
    assert resource.tags == {"environment": "test"}

    properties = resource.properties
    assert properties["project_id"] == "demo-project"
    assert properties["project_number"] == "123"
    assert properties["location_type"] == "region"
    assert properties["storage_class"] == "STANDARD"
    assert properties["versioning_enabled"] is True
    assert properties["encryption"]["default_kms_key_name"].endswith("/k")
    assert properties["collection_errors"] == []
    json.dumps(properties)


def test_paginated_discovery_uses_the_requested_project():
    def pages(query):
        if "pageToken" in query:
            return {"items": [bucket("bucket-b")]}
        return {"items": [bucket("bucket-a")], "nextPageToken": "next"}

    table = routes(bucket("bucket-a"), bucket("bucket-b"))
    table[LIST] = pages
    collector, transport = make_collector(table)

    assert [item.name for item in collector.collect()] == ["bucket-a", "bucket-b"]

    listings = [query for _, path, query in transport.requests if path == LIST]
    assert len(listings) == 2
    assert all(query["project"] == ["demo-project"] for query in listings)
    assert all("returnPartialSuccess" not in query for query in listings)
    assert {method for method, _, _ in transport.requests} == {"GET"}


def test_empty_project():
    collector, _ = make_collector({LIST: {"kind": "storage#buckets"}})

    assert collector.collect() == []


@pytest.mark.parametrize(
    ("response", "error"),
    [
        ((401, {}), api_exceptions.Unauthorized),
        ((403, {}), api_exceptions.Forbidden),
        ((500, {}), api_exceptions.InternalServerError),
        (requests.ConnectionError("offline"), requests.ConnectionError),
    ],
)
def test_discovery_failure_is_raised(response, error):
    collector, _ = make_collector({LIST: response})

    with pytest.raises(error):
        collector.collect()


def test_failure_on_a_later_page_does_not_return_partial_discovery():
    def pages(query):
        if "pageToken" in query:
            return (500, {})
        return {"items": [bucket()], "nextPageToken": "next"}

    table = routes(bucket())
    table[LIST] = pages
    collector, _ = make_collector(table)

    with pytest.raises(api_exceptions.InternalServerError):
        collector.collect()


def test_bucket_without_a_name_is_not_silently_skipped():
    collector, _ = make_collector({LIST: {"items": [{"id": "x"}]}})

    with pytest.raises(ValueError, match="without a valid name"):
        collector.collect()


@pytest.mark.parametrize("project", [None, "", "  "])
def test_project_id_is_required(project):
    with pytest.raises(ValueError, match="project ID"):
        GCPCollector(project)


def test_default_credentials_are_resolved_once_and_shared(monkeypatch):
    credentials = AnonymousCredentials()
    calls, seen = [], {}

    def default(**kwargs):
        calls.append(kwargs)
        return credentials, "adc-project"

    def client(**kwargs):
        seen.update(kwargs)
        return object()

    monkeypatch.setattr(google.auth, "default", default)
    monkeypatch.setattr(storage, "Client", client)
    monkeypatch.setattr(client, "SCOPE", ("scope",), raising=False)
    collector = GCPCollector(" demo-project ")

    assert calls == [{"scopes": ["scope", CLOUD_PLATFORM_SCOPE]}]
    assert seen == {"project": "demo-project", "credentials": credentials}
    assert isinstance(collector.session, auth_requests.AuthorizedSession)
    assert collector.session.credentials is credentials


def test_missing_application_default_credentials_are_raised(monkeypatch):
    def default(**kwargs):
        raise auth_exceptions.DefaultCredentialsError("none found")

    monkeypatch.setattr(google.auth, "default", default)

    with pytest.raises(auth_exceptions.DefaultCredentialsError):
        GCPCollector("demo-project")


@pytest.mark.parametrize("name", ["storage_client", "session"])
def test_client_and_session_must_be_injected_together(name):
    with pytest.raises(ValueError, match="both"):
        GCPCollector("demo-project", **{name: object()})


class ExpiredCredentials(Credentials):
    def refresh(self, request):
        raise auth_exceptions.RefreshError("expired")


def test_credential_refresh_failure_is_raised_by_the_real_auth_session():
    session = AuthorizedSession(ExpiredCredentials())
    collector, _ = make_collector(routes(bucket()), session=session)

    with pytest.raises(auth_exceptions.RefreshError):
        collector.collect()


@pytest.mark.parametrize(
    "source", ["iam", "iam_analysis", "acl", "default_acl", "object_acls"]
)
def test_authentication_failure_during_evidence_collection_is_raised(source):
    with pytest.raises(api_exceptions.Unauthorized):
        collect_one(**{source: (401, {})})


# Metadata: absent is never a default


def test_absent_metadata_stays_unknown():
    resource = collect_one({"name": "bucket-a"})
    properties = resource.properties

    assert resource.region == "unknown"
    assert resource.tags == {}

    for key in (
        "public_access_prevention",
        "uniform_bucket_level_access",
        "versioning_enabled",
        "encryption",
    ):
        assert properties[key] is None, key

    for key in (
        "location_status",
        "storage_class_status",
        "public_access_prevention_status",
        "uniform_bucket_level_access_status",
        "versioning_status",
        "encryption_status",
        "labels_status",
    ):
        assert properties[key] == "not_returned", key

    # Unknown uniform access does not suppress ACL collection.
    assert properties["bucket_acl_status"] == "available"


@pytest.mark.parametrize(
    ("value", "expected", "status"),
    [
        ("enforced", "enforced", "available"),
        ("inherited", "inherited", "available"),
        ("unspecified", "unspecified", "unrecognized"),
        ("", None, "invalid_response"),
        (None, None, "invalid_response"),
    ],
)
def test_public_access_prevention(value, expected, status):
    properties = collect_one(bucket(prevention=value)).properties

    assert properties["public_access_prevention"] == expected
    assert properties["public_access_prevention_status"] == status


@pytest.mark.parametrize(
    ("extra", "key"),
    [
        ({"versioning": {"enabled": "false"}}, "versioning_status"),
        ({"versioning": "off"}, "versioning_status"),
        ({"encryption": "none"}, "encryption_status"),
        ({"labels": ["a"]}, "labels_status"),
        ({"iamConfiguration": []}, "uniform_bucket_level_access_status"),
    ],
)
def test_malformed_metadata(extra, key):
    properties = collect_one({**bucket(), **extra}).properties

    assert properties[key] == "invalid_response"


def test_versioning_disabled_is_preserved():
    properties = collect_one(bucket(versioning={"enabled": False})).properties

    assert properties["versioning_enabled"] is False
    assert properties["versioning_status"] == "available"


# IAM


def test_iam_policy_version_3_is_requested():
    collector, transport = make_collector(routes(bucket()))
    collector.collect()

    [query] = [q for _, path, q in transport.requests if path.endswith("/iam")]
    assert query["optionsRequestedPolicyVersion"] == ["3"]


def test_iam_members_and_conditions_are_preserved():
    condition = {
        "title": "temporary",
        "description": "until June",
        "expression": 'request.time < timestamp("2027-06-01T00:00:00Z")',
    }
    policy = {
        "version": 3,
        "etag": "CAI=",
        "bindings": [
            {
                "role": "roles/storage.objectViewer",
                "members": ["allUsers", "allAuthenticatedUsers", "user:a@b.example"],
            },
            {
                "role": "roles/storage.objectAdmin",
                "members": ["group:ops@b.example"],
                "condition": condition,
            },
        ],
    }
    properties = collect_one(iam=policy).properties

    assert properties["iam_policy_status"] == "available"
    first, second = properties["iam_policy"]["bindings"]
    assert first["members"] == [
        "allAuthenticatedUsers",
        "allUsers",
        "user:a@b.example",
    ]
    assert first["condition"] is None
    assert second["condition"] == condition
    assert properties["iam_policy"]["version"] == 3


@pytest.mark.parametrize(
    "members",
    [["allUsers"], ["allAuthenticatedUsers"], ["user:a@b.example", "allUsers"]],
)
def test_condition_on_a_public_principal_is_unrecognized_and_preserved(members):
    conditional = {
        "role": "roles/storage.objectViewer",
        "members": members,
        "condition": {"title": "t", "expression": "true"},
    }
    plain = {"role": "roles/storage.objectAdmin", "members": ["allUsers"]}
    policy = {"version": 3, "etag": "CAI=", "bindings": [conditional, plain]}
    properties = collect_one(iam=policy).properties

    assert properties["iam_policy_status"] == "unrecognized"
    first, second = properties["iam_policy"]["bindings"]
    assert first == {**conditional, "members": sorted(members)}
    assert second == {**plain, "condition": None}
    assert properties["collection_errors"] == []


def test_policy_with_etag_and_no_bindings_is_available():
    properties = collect_one(iam={"etag": "CAE=", "version": 1}).properties

    assert properties["iam_policy_status"] == "available"
    assert properties["iam_policy"]["bindings"] == []


def binding(**values):
    return {"etag": "CAE=", "bindings": [values]}


@pytest.mark.parametrize(
    "response",
    [
        {},
        {"bindings": []},
        binding(members=["allUsers"]),
        binding(role="roles/x"),
        binding(role="roles/x", members="allUsers"),
        binding(role="roles/x", members=[5]),
        binding(role="roles/x", members=["allUsers"], condition={}),
        {"etag": "CAE=", "bindings": ["bad"]},
        {"etag": "CAE=", "bindings": {}},
        {"etag": "CAE=", "version": "3"},
        [],
        b"not json",
    ],
    ids=[
        "empty-body",
        "no-etag",
        "no-role",
        "no-members",
        "members-is-a-string",
        "member-not-a-string",
        "condition-without-expression",
        "binding-not-an-object",
        "bindings-not-a-list",
        "version-not-a-number",
        "body-not-an-object",
        "unreadable-body",
    ],
)
def test_malformed_iam_policy_is_not_an_empty_policy(response):
    properties = collect_one(iam=response).properties

    assert properties["iam_policy"] is None
    assert properties["iam_policy_status"] == "invalid_response"


# ACLs


def test_bucket_and_default_object_acls_are_collected():
    properties = collect_one().properties

    assert properties["bucket_acl"] == [
        {"entity": "project-owners-123", "role": "OWNER"}
    ]
    assert properties["default_object_acl"] == [
        {"entity": "allUsers", "role": "READER"}
    ]
    assert properties["bucket_acl_status"] == "available"
    assert properties["default_object_acl_status"] == "available"


def test_uniform_access_skips_acl_requests():
    collector, transport = make_collector(routes(bucket(uniform=True)))
    [resource] = collector.collect()

    for source in ("bucket_acl", "default_object_acl"):
        assert resource.properties[source] is None
        assert resource.properties[f"{source}_status"] == "not_applicable"

    paths = [path for _, path, _ in transport.requests]
    assert not any(path.lower().endswith("acl") for path in paths)


ACL_SOURCES = [
    ("acl", "bucket_acl", "storage#bucketAccessControls"),
    ("default_acl", "default_object_acl", "storage#objectAccessControls"),
]


@pytest.mark.parametrize(("source", "name", "kind"), ACL_SOURCES)
def test_explicit_empty_acl_is_available(source, name, kind):
    properties = collect_one(**{source: {"kind": kind, "items": []}}).properties

    assert properties[name] == []
    assert properties[f"{name}_status"] == "available"


@pytest.mark.parametrize(("source", "name", "kind"), ACL_SOURCES)
def test_acl_without_items_is_unconfirmed(source, name, kind):
    properties = collect_one(**{source: {"kind": kind}}).properties

    assert properties[name] == []
    assert properties[f"{name}_status"] == "empty_unconfirmed"


@pytest.mark.parametrize("body", [{}, {"items": []}, {"items": "entry"}])
@pytest.mark.parametrize(("source", "name", "kind"), ACL_SOURCES)
def test_acl_without_kind_is_rejected(source, name, kind, body):
    properties = collect_one(**{source: body}).properties

    assert properties[name] is None
    assert properties[f"{name}_status"] == "invalid_response"


@pytest.mark.parametrize("wrong", ["storage#policy", "other", "", None])
@pytest.mark.parametrize(("source", "name", "kind"), ACL_SOURCES)
def test_acl_with_incorrect_kind_is_rejected(source, name, kind, wrong):
    properties = collect_one(**{source: {"kind": wrong, "items": []}}).properties

    assert properties[name] is None
    assert properties[f"{name}_status"] == "invalid_response"


@pytest.mark.parametrize(("source", "name", "kind"), ACL_SOURCES)
def test_acl_with_the_other_lists_kind_is_rejected(source, name, kind):
    [other] = [value for _, _, value in ACL_SOURCES if value != kind]
    properties = collect_one(**{source: {"kind": other, "items": []}}).properties

    assert properties[name] is None
    assert properties[f"{name}_status"] == "invalid_response"


GOOD_ENTRY = {"entity": "allUsers", "role": "READER"}


@pytest.mark.parametrize(
    "response",
    [
        # The SDK silently drops the first two.
        {"items": [GOOD_ENTRY, {"entity": "allUsers", "role": ""}]},
        {"items": [GOOD_ENTRY, {"entity": "allUsers", "role": None}]},
        {"items": [GOOD_ENTRY, {"entity": "allUsers"}]},
        {"items": [GOOD_ENTRY, {"role": "READER"}]},
        {"items": [GOOD_ENTRY, {"entity": "somethingNew", "role": "READER"}]},
        {"items": [GOOD_ENTRY, {"entity": "user-", "role": "READER"}]},
        {"items": [GOOD_ENTRY, "bad"]},
        {"items": {}},
        {"items": None},
        [],
        b"not json",
    ],
)
@pytest.mark.parametrize("source", ["acl", "default_acl"])
def test_malformed_acl_is_rejected_as_a_whole(source, response):
    kinds = {key: kind for key, _, kind in ACL_SOURCES}

    if isinstance(response, dict):
        response = {"kind": kinds[source], **response}

    properties = collect_one(**{source: response}).properties
    failed = "bucket_acl" if source == "acl" else "default_object_acl"

    assert properties[failed] is None
    assert properties[f"{failed}_status"] == "invalid_response"


@pytest.mark.parametrize(
    ("source", "name", "role"),
    [
        ("acl", "bucket_acl", "SUPERUSER"),
        ("default_acl", "default_object_acl", "WRITER"),
    ],
)
def test_unknown_acl_role_is_unrecognized_and_preserved(source, name, role):
    entry = {"entity": "allUsers", "role": role}
    kinds = {key: kind for key, _, kind in ACL_SOURCES}
    body = {"kind": kinds[source], "items": [entry]}
    properties = collect_one(**{source: body}).properties

    assert properties[name] == [entry]
    assert properties[f"{name}_status"] == "unrecognized"


def test_listing_fields_are_not_used_as_iam_or_acl_evidence():
    item = bucket(acl=[GOOD_ENTRY], iamPolicy={"bindings": []})
    collector, transport = make_collector(routes(item))
    [resource] = collector.collect()

    assert resource.properties["bucket_acl"] == BUCKET_ACL["items"]
    assert [path for _, path, _ in transport.requests] == [
        LIST,
        ORG_POLICY,
        f"{LIST}/bucket-a/iam",
        PROJECT_ANALYSIS,
        f"{LIST}/bucket-a/acl",
        f"{LIST}/bucket-a/defaultObjectAcl",
        f"{LIST}/bucket-a/o",
    ]


def test_collector_uses_no_private_sdk_members():
    tree = ast.parse(inspect.getsource(gcp))
    private = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr.startswith("_")
        and not node.attr.endswith("__")
        and not (isinstance(node.value, ast.Name) and node.value.id == "self")
    }

    assert private == set()


# Programming errors stay visible


@pytest.mark.parametrize(
    "error", [TypeError, KeyError, AttributeError, ValueError, RuntimeError]
)
@pytest.mark.parametrize(
    "function",
    [
        "_validate_policy",
        "_validate_acl",
        "_validate_policy_analysis",
        "_validate_object_acl_page",
    ],
)
def test_errors_in_collector_code_propagate(monkeypatch, function, error):
    def broken(*args):
        raise error("bug")

    monkeypatch.setattr(gcp, function, broken)

    with pytest.raises(error):
        collect_one()


# Timeouts and retries with the collector's own policy


class Clock:
    """Replace sleeping so retry behaviour can be measured instantly."""

    def __init__(self, monkeypatch):
        self.now = 0.0
        monkeypatch.setattr(time, "monotonic", lambda: self.now)
        monkeypatch.setattr(time, "sleep", self.advance)

    def advance(self, seconds):
        self.now += seconds


def test_reads_use_configured_request_timeouts():
    collector, transport = make_collector(routes(bucket()))
    collector.collect()

    reads = [timeout for path, timeout in transport.timeouts if path != LIST]
    assert reads == [10, 10, 30, 10, 10, 10]


@pytest.mark.parametrize(
    ("failure", "cost", "status"),
    [((503, {}), 0, "api_error"), ("timeout", 10, "network_error")],
)
def test_reads_stop_retrying_at_the_deadline(monkeypatch, failure, cost, status):
    clock = Clock(monkeypatch)
    attempts = []

    def failing(query):
        attempts.append(clock.now)
        clock.advance(cost)

        if failure == "timeout":
            raise requests.Timeout("slow")

        return failure

    table = routes(bucket(uniform=True))
    table[f"{LIST}/bucket-a/iam"] = failing
    collector, _ = make_collector(table, retry=None)
    [resource] = collector.collect()

    assert resource.properties["iam_policy_status"] == status
    assert len(attempts) > 1
    # No attempt starts after 30s; the last one may run for its own timeout.
    assert attempts[-1] <= 30
    assert clock.now <= 30 + cost


def test_transient_read_failure_is_retried(monkeypatch):
    Clock(monkeypatch)
    responses = [(503, {}), (429, {}), IAM]
    table = routes(bucket(uniform=True))
    table[f"{LIST}/bucket-a/iam"] = lambda query: responses.pop(0)
    collector, _ = make_collector(table, retry=None)
    [resource] = collector.collect()

    assert resource.properties["iam_policy_status"] == "available"
    assert responses == []


class StallingHandler(BaseHTTPRequestHandler):
    """List one bucket, then never answer in time."""

    def do_GET(self):
        if urlsplit(self.path).path != LIST:
            self.server.release.wait(5)
            return

        content = json.dumps({"items": [bucket(uniform=True)]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, *args):
        pass


def test_stalled_server_is_abandoned_over_a_real_socket(monkeypatch):
    # Shortened limits: this checks that they are applied to real connections.
    monkeypatch.setattr(gcp, "REQUEST_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(gcp, "POLICY_ANALYSIS_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(gcp, "READ_DEADLINE_SECONDS", 0.5)
    server = ThreadingHTTPServer(("127.0.0.1", 0), StallingHandler)
    server.release = threading.Event()
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        session = requests.Session()
        session.trust_env = False
        session.is_mtls = False
        # Route Policy Analyzer through the same local server so this test
        # never makes an unauthenticated request to the real Cloud Asset API.
        # The handler deliberately stalls every non-list request.
        monkeypatch.setattr(
            gcp, "CLOUD_ASSET_API_ENDPOINT", f"http://127.0.0.1:{server.server_port}"
        )
        client = storage.Client(
            project="demo-project",
            credentials=AnonymousCredentials(),
            _http=session,
            client_options={"api_endpoint": f"http://127.0.0.1:{server.server_port}"},
        )
        collector = GCPCollector("demo-project", client, session)
        started = time.monotonic()
        [resource] = collector.collect()
        elapsed = time.monotonic() - started
    finally:
        server.release.set()
        server.shutdown()
        server.server_close()

    assert resource.properties["iam_policy_status"] == "network_error"
    assert elapsed < 4


# Failures and partial collection


@pytest.mark.parametrize(
    ("response", "status"),
    [
        ((400, {}), "api_error"),
        ((403, {}), "access_denied"),
        ((404, {}), "not_found"),
        ((429, {}), "quota_exceeded"),
        ((503, {}), "api_error"),
        (requests.ConnectionError("offline"), "network_error"),
        (requests.Timeout("slow"), "network_error"),
    ],
)
@pytest.mark.parametrize(
    "source", ["iam", "iam_analysis", "acl", "default_acl", "object_acls"]
)
def test_failed_read_is_recorded_and_other_evidence_kept(source, response, status):
    resource = collect_one(**{source: response})
    properties = resource.properties
    names = {
        "iam": ("iam_policy", "iam_policy_status", "iam_policy"),
        "iam_analysis": (
            "iam_policy_analysis",
            "iam_policy_analysis_status",
            "iam_policy_analysis",
        ),
        "acl": ("bucket_acl", "bucket_acl_status", "bucket_acl"),
        "default_acl": (
            "default_object_acl",
            "default_object_acl_status",
            "default_object_acl",
        ),
        "object_acls": (
            "object_acl_public_entries",
            "object_acls_status",
            "object_acls",
        ),
    }
    failed_value, failed_status, source_name = names[source]

    if source == "iam_analysis":
        assert properties[failed_value]["fully_explored"] is False
    else:
        assert properties[failed_value] is None or properties[failed_value] == []

    assert properties[failed_status] == status
    assert any(
        error["source"] == source_name and error["status"] == status
        for error in properties["collection_errors"]
    )


def test_one_failing_bucket_does_not_stop_the_others():
    table = routes(bucket("bucket-a"), bucket("bucket-b"))
    table[f"{LIST}/bucket-a/iam"] = (403, {})
    collector, _ = make_collector(table)

    first, second = collector.collect()

    assert first.properties["iam_policy_status"] == "access_denied"
    assert second.properties["iam_policy_status"] == "available"
    assert second.properties["collection_errors"] == []


@pytest.mark.parametrize(
    ("cause", "status"),
    [
        (requests.ConnectionError("offline"), "network_error"),
        (api_exceptions.ServiceUnavailable("busy"), "api_error"),
        (api_exceptions.ResourceExhausted("quota"), "quota_exceeded"),
    ],
)
def test_exhausted_retries_are_classified(cause, status):
    def operation():
        raise api_exceptions.RetryError("deadline", cause)

    assert gcp._read(operation) == (None, status, "RetryError")


def test_authentication_error_inside_exhausted_retries_is_raised():
    def operation():
        cause = auth_exceptions.TransportError("token endpoint unreachable")
        raise api_exceptions.RetryError("deadline", cause)

    with pytest.raises(auth_exceptions.TransportError):
        gcp._read(operation)


def test_programming_errors_of_other_types_are_not_swallowed():
    def operation():
        raise RuntimeError("bug")

    with pytest.raises(RuntimeError):
        gcp._read(operation)


def test_collected_buckets_receive_gcp_storage_assessments():
    resource = collect_one(project_policy={"spec": {"rules": [{"enforce": "unknown"}]}})
    result = scan_resources_detailed([resource])

    assert result.findings == []
    assessments = {item.rule_id: item for item in result.assessments}

    assert set(assessments) == {"GCPSTORAGE001", "GCPSTORAGE002"}
    assert assessments["GCPSTORAGE001"].status == AssessmentStatus.NOT_ASSESSED
    assert assessments["GCPSTORAGE002"].status == AssessmentStatus.NOT_ASSESSED
    assert (
        assessments["GCPSTORAGE002"].reason
        == "Public ACL access exists, but effective Public Access Prevention "
        "could not be established."
    )


# Public grants alongside evidence the collector marks unrecognized

ENFORCED_ORG_POLICY = {"spec": {"rules": [{"enforce": True}]}}
PRIVATE_BUCKET_ACL = BUCKET_ACL["items"][0]
CONDITION = {"title": "temporary", "expression": "request.time < timestamp('2030')"}


def public_binding(principal, condition=None):
    value = {"role": "roles/storage.objectViewer", "members": [principal]}

    if condition is not None:
        value["condition"] = condition

    return value


def assess(rule_id, item=None, **overrides):
    result = scan_resources_detailed([collect_one(item, **overrides)])
    [assessment] = [a for a in result.assessments if a.rule_id == rule_id]
    assert any(f.rule_id == rule_id for f in result.findings) == (
        assessment.status == AssessmentStatus.FAIL
    )
    return assessment


@pytest.mark.parametrize("principal", gcp.PUBLIC_PRINCIPALS)
@pytest.mark.parametrize(
    ("unconditional", "conditional", "project_policy", "expected"),
    [
        (True, False, DEFAULT_ORG_POLICY, AssessmentStatus.FAIL),
        (False, True, DEFAULT_ORG_POLICY, AssessmentStatus.NOT_ASSESSED),
        (True, True, DEFAULT_ORG_POLICY, AssessmentStatus.FAIL),
        (True, False, ENFORCED_ORG_POLICY, AssessmentStatus.PASS),
        (False, True, ENFORCED_ORG_POLICY, AssessmentStatus.PASS),
        (True, True, ENFORCED_ORG_POLICY, AssessmentStatus.PASS),
        (True, True, (403, {}), AssessmentStatus.NOT_ASSESSED),
    ],
)
def test_collected_public_iam_grants(
    principal, unconditional, conditional, project_policy, expected
):
    bindings = []

    if unconditional:
        bindings.append(public_binding(principal))

    if conditional:
        bindings.append(public_binding(principal, CONDITION))

    analysis_results = []
    for binding in bindings:
        analysis_results.append(
            policy_analysis_result(
                principal,
                condition=binding.get("condition"),
                evaluation=("CONDITIONAL" if binding.get("condition") else None),
            )
        )

    assessment = assess(
        "GCPSTORAGE001",
        iam={**IAM, "version": 3, "bindings": bindings},
        iam_analysis=policy_analysis_response(*analysis_results),
        project_policy=project_policy,
    )

    assert assessment.status == expected


def test_malformed_binding_rejects_the_whole_collected_policy():
    bindings = [public_binding("allUsers"), {"role": "roles/storage.objectViewer"}]

    assessment = assess("GCPSTORAGE001", iam={**IAM, "bindings": bindings})

    assert assessment.status == AssessmentStatus.NOT_ASSESSED


@pytest.mark.parametrize("principal", gcp.PUBLIC_PRINCIPALS)
@pytest.mark.parametrize(
    ("source", "name", "role"),
    [
        ("acl", "bucket_acl", "OWNER"),
        ("acl", "bucket_acl", "READER"),
        ("acl", "bucket_acl", "WRITER"),
        ("default_acl", "default_object_acl", "OWNER"),
        ("default_acl", "default_object_acl", "READER"),
    ],
)
def test_collected_public_acl_survives_unrelated_unknown_role(
    principal, source, name, role
):
    body = BUCKET_ACL if source == "acl" else OBJECT_ACL
    items = [
        {"entity": principal, "role": role},
        {"entity": "user-a@example.com", "role": "FUTURE_ROLE"},
    ]
    private = {**BUCKET_ACL, "items": [PRIVATE_BUCKET_ACL]}
    overrides = {
        "acl": private,
        "default_acl": {**OBJECT_ACL, "items": [PRIVATE_BUCKET_ACL]},
        source: {**body, "items": items},
    }

    assessment = assess("GCPSTORAGE002", **overrides)

    assert assessment.status == AssessmentStatus.FAIL
    assert assessment.reason == f"{name} evidence is unavailable or unrecognized."


@pytest.mark.parametrize("principal", gcp.PUBLIC_PRINCIPALS)
@pytest.mark.parametrize(
    ("source", "role"),
    [("acl", "FUTURE_ROLE"), ("default_acl", "WRITER")],
)
def test_collected_public_acl_with_unknown_role_is_not_a_grant(principal, source, role):
    body = BUCKET_ACL if source == "acl" else OBJECT_ACL
    overrides = {
        "default_acl": {**OBJECT_ACL, "items": []},
        source: {**body, "items": [{"entity": principal, "role": role}]},
    }

    assessment = assess("GCPSTORAGE002", **overrides)

    assert assessment.status == AssessmentStatus.NOT_ASSESSED


@pytest.mark.parametrize(
    "response",
    [
        (403, {}),
        b"not json",
        {**BUCKET_ACL, "items": [{"entity": "allUsers", "role": "READER"}, {}]},
    ],
)
def test_unreadable_or_malformed_acl_is_not_a_grant(response):
    assessment = assess(
        "GCPSTORAGE002",
        acl=response,
        default_acl={**OBJECT_ACL, "items": []},
    )

    assert assessment.status == AssessmentStatus.NOT_ASSESSED


def test_public_acl_with_unknown_role_under_enforced_bucket_pap_has_no_finding():
    assessment = assess(
        "GCPSTORAGE002",
        bucket(prevention="enforced"),
        acl={
            **BUCKET_ACL,
            "items": [
                {"entity": "allUsers", "role": "READER"},
                {"entity": "user-a@example.com", "role": "FUTURE_ROLE"},
            ],
        },
    )

    assert assessment.status == AssessmentStatus.PASS


# The rules repeat the collector's format checks, so the two must agree.


@pytest.mark.parametrize(
    "member", ["allUsers", "allAuthenticatedUsers", "user:a@b.com", "nobody", "", 1]
)
def test_rule_and_collector_agree_on_iam_principals(member):
    assert gcp_storage._is_principal(member) == gcp._is_principal(member)


@pytest.mark.parametrize(
    "entity",
    [
        "allUsers",
        "allAuthenticatedUsers",
        "user-a@b.com",
        "group-g",
        "domain-d",
        "project-p",
        "user-",
        "nobody",
        "",
        1,
    ],
)
def test_rule_and_collector_agree_on_acl_entities(entity):
    entry = {"entity": entity, "role": "READER"}

    assert gcp_storage._is_valid_acl_entry(entry) == gcp._is_entity(entity)


# Cloud Asset Policy Analyzer


def policy_analysis_result(
    principal="allUsers",
    *,
    condition=None,
    evaluation=None,
    permission="storage.objects.get",
    fully_explored=True,
):
    binding = {
        "role": "roles/storage.objectViewer",
        "members": [principal],
    }

    if condition is not None:
        binding["condition"] = condition

    access_control_list = {
        "resources": [
            {
                "fullResourceName": "//storage.googleapis.com/bucket-a",
                "analysisState": {"code": "OK"},
            }
        ],
        "accesses": [
            {
                "permission": permission,
                "analysisState": {"code": "OK"},
            }
        ],
    }

    if evaluation is not None:
        access_control_list["conditionEvaluation"] = {"evaluationValue": evaluation}

    return {
        "attachedResourceFullName": (
            "//cloudresourcemanager.googleapis.com/projects/123"
        ),
        "iamBinding": binding,
        "accessControlLists": [access_control_list],
        "fullyExplored": fully_explored,
    }


def policy_analysis_response(*results, fully_explored=True, errors=None):
    analysis = {
        "fullyExplored": fully_explored,
        "analysisResults": list(results),
    }

    if errors is not None:
        analysis["nonCriticalErrors"] = errors

    return {"fullyExplored": fully_explored, "mainAnalysis": analysis}


def test_organization_id_is_validated_before_client_initialization():
    for value in ("", "abc", "123/456", "12.3", "  "):
        with pytest.raises(ValueError, match="numeric GCP organization ID"):
            GCPCollector("demo-project", organization_id=value)


def test_policy_analyzer_uses_organization_scope_and_bucket_resource_name():
    collector, transport = make_collector(
        routes(bucket()), organization_id="123456789012"
    )
    collector.collect()

    [request] = [
        item for item in transport.requests if item[1] == ORGANIZATION_ANALYSIS
    ]
    method, _, query = request

    assert method == "GET"
    assert query["analysisQuery.resourceSelector.fullResourceName"] == [
        "//storage.googleapis.com/bucket-a"
    ]
    assert query["analysisQuery.accessSelector.permissions"] == [
        "storage.objects.get",
        "storage.objects.list",
        "storage.objects.create",
        "storage.objects.update",
        "storage.objects.delete",
        "storage.objects.getIamPolicy",
        "storage.objects.setIamPolicy",
    ]


def test_project_only_policy_analysis_scope_is_recorded():
    properties = collect_one().properties

    assert properties["iam_policy_analysis"]["scope"] == "projects/demo-project"
    assert properties["iam_policy_analysis"]["scope_type"] == "project"
    assert properties["iam_policy_analysis_status"] == "available"


def test_organization_scope_verification_follows_folder_parents():
    table = routes(bucket())
    table[RESOURCE_MANAGER_PROJECT] = {
        "name": "projects/123",
        "projectId": "demo-project",
        "parent": "folders/777",
    }
    table[RESOURCE_MANAGER_FOLDER] = {
        "name": "folders/777",
        "parent": "organizations/123456789012",
    }
    collector, transport = make_collector(
        table,
        organization_id="123456789012",
    )

    [resource] = collector.collect()

    assert resource.properties["organization_scope_verified"] is True
    assert resource.properties["iam_policy_analysis_status"] == "available"
    requested = [path for _, path, _ in transport.requests]
    assert RESOURCE_MANAGER_PROJECT in requested
    assert RESOURCE_MANAGER_FOLDER in requested


def test_wrong_organization_does_not_run_analyzer_or_allow_clean_iam_pass():
    table = routes(bucket())
    table[RESOURCE_MANAGER_PROJECT] = {
        "name": "projects/123",
        "projectId": "demo-project",
        "parent": "organizations/999999999999",
    }
    collector, transport = make_collector(
        table,
        organization_id="123456789012",
    )

    [resource] = collector.collect()

    assert resource.properties["organization_scope_verified"] is False
    assert resource.properties["iam_policy_analysis_status"] == "scope_unverified"
    assert ORGANIZATION_ANALYSIS not in [path for _, path, _ in transport.requests]
    result = scan_resources_detailed([resource])
    iam_assessment = next(
        item for item in result.assessments if item.rule_id == "GCPSTORAGE001"
    )
    assert iam_assessment.status == AssessmentStatus.NOT_ASSESSED


def test_unreadable_organization_hierarchy_is_not_clean_iam_evidence():
    table = routes(bucket())
    table[RESOURCE_MANAGER_PROJECT] = (403, {})
    collector, _ = make_collector(table, organization_id="123456789012")

    [resource] = collector.collect()

    assert resource.properties["organization_scope_status"] == "access_denied"
    assert resource.properties["iam_policy_analysis_status"] == "scope_unverified"
    result = scan_resources_detailed([resource])
    iam_assessment = next(
        item for item in result.assessments if item.rule_id == "GCPSTORAGE001"
    )
    assert iam_assessment.status == AssessmentStatus.NOT_ASSESSED


def test_organization_policy_analysis_scope_is_recorded():
    properties = collect_one(organization_id="123456789012").properties

    assert properties["iam_policy_analysis"]["scope"] == "organizations/123456789012"
    assert properties["iam_policy_analysis"]["scope_type"] == "organization"


def test_policy_analyzer_preserves_confirmed_inherited_public_grants():
    response = policy_analysis_response(policy_analysis_result("allUsers"))
    properties = collect_one(iam_analysis=response).properties

    assert properties["iam_policy_analysis_status"] == "available"
    assert properties["iam_policy_analysis"]["public_grants"] == [
        {
            "principal": "allUsers",
            "role": "roles/storage.objectViewer",
            "attached_resource": ("//cloudresourcemanager.googleapis.com/projects/123"),
            "permissions": ["storage.objects.get"],
        }
    ]


def test_policy_analyzer_accepts_exact_legacy_bucket_resource_name():
    result = policy_analysis_result("allUsers")
    result["accessControlLists"][0]["resources"][0]["fullResourceName"] = (
        "//storage.googleapis.com/projects/_/buckets/bucket-a"
    )

    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis_status"] == "available"
    assert len(properties["iam_policy_analysis"]["public_grants"]) == 1


def test_policy_analyzer_only_records_permissions_for_the_matching_resource():
    result = policy_analysis_result("allUsers")
    result["accessControlLists"] = [
        {
            "resources": [
                {
                    "fullResourceName": "//storage.googleapis.com/bucket-a",
                    "analysisState": {"code": "OK"},
                }
            ],
            "accesses": [
                {
                    "permission": "storage.objects.delete",
                    "analysisState": {"code": "OK"},
                }
            ],
        },
        {
            "resources": [
                {
                    "fullResourceName": "//storage.googleapis.com/other-bucket",
                    "analysisState": {"code": "OK"},
                }
            ],
            "accesses": [
                {
                    "permission": "storage.objects.get",
                    "analysisState": {"code": "OK"},
                }
            ],
        },
    ]

    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis"]["public_grants"][0]["permissions"] == [
        "storage.objects.delete"
    ]


def test_policy_analyzer_preserves_all_authenticated_users_grants():
    response = policy_analysis_response(policy_analysis_result("allAuthenticatedUsers"))
    properties = collect_one(iam_analysis=response).properties

    assert properties["iam_policy_analysis"]["public_grants"][0]["principal"] == (
        "allAuthenticatedUsers"
    )


def test_policy_analyzer_keeps_positive_results_when_other_analysis_is_incomplete():
    response = policy_analysis_response(
        policy_analysis_result("allUsers", fully_explored=False),
        fully_explored=False,
        errors=[{"code": "PERMISSION_DENIED", "cause": "partial"}],
    )
    properties = collect_one(iam_analysis=response).properties

    assert properties["iam_policy_analysis_status"] == "unrecognized"
    assert properties["iam_policy_analysis"]["fully_explored"] is False
    assert len(properties["iam_policy_analysis"]["public_grants"]) == 1


def test_policy_analyzer_keeps_confirmed_grant_when_another_acl_is_malformed():
    result = policy_analysis_result("allUsers")
    result["accessControlLists"].append({"resources": "malformed", "accesses": []})

    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis_status"] == "unrecognized"
    assert properties["iam_policy_analysis"]["fully_explored"] is False
    assert len(properties["iam_policy_analysis"]["public_grants"]) == 1


def test_policy_analyzer_conditional_public_grant_is_not_assumed_unconditional():
    response = policy_analysis_response(
        policy_analysis_result(
            condition={
                "title": "time",
                "expression": "request.time < timestamp('2030')",
            },
            evaluation="CONDITIONAL",
        )
    )
    properties = collect_one(iam_analysis=response).properties

    assert properties["iam_policy_analysis"]["public_grants"] == []
    assert len(properties["iam_policy_analysis"]["conditional_public_grants"]) == 1


def test_policy_analyzer_false_condition_does_not_become_a_public_grant():
    response = policy_analysis_response(
        policy_analysis_result(
            condition={
                "title": "time",
                "expression": "request.time < timestamp('2030')",
            },
            evaluation="FALSE",
        )
    )
    properties = collect_one(iam_analysis=response).properties

    assert properties["iam_policy_analysis_status"] == "available"
    assert properties["iam_policy_analysis"]["public_grants"] == []
    assert properties["iam_policy_analysis"]["conditional_public_grants"] == []


def test_policy_analyzer_incomplete_resource_or_permission_state_is_not_trusted():
    result = policy_analysis_result()
    result["accessControlLists"][0]["accesses"][0]["analysisState"]["code"] = (
        "PERMISSION_DENIED"
    )
    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis_status"] == "unrecognized"
    assert properties["iam_policy_analysis"]["public_grants"] == []


def test_policy_analyzer_accepts_present_empty_state_as_default_ok():
    result = policy_analysis_result()

    for resource in result["accessControlLists"][0]["resources"]:
        resource["analysisState"] = {}

    for access in result["accessControlLists"][0]["accesses"]:
        access["analysisState"] = {}

    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis_status"] == "available"
    assert properties["iam_policy_analysis"]["fully_explored"] is True
    assert len(properties["iam_policy_analysis"]["public_grants"]) == 1


@pytest.mark.parametrize("section", ["resources", "accesses"])
def test_policy_analyzer_accepts_omitted_state_on_fully_explored_result(section):
    result = policy_analysis_result()
    del result["accessControlLists"][0][section][0]["analysisState"]

    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis_status"] == "available"
    assert properties["iam_policy_analysis"]["fully_explored"] is True
    assert len(properties["iam_policy_analysis"]["public_grants"]) == 1


@pytest.mark.parametrize("section", ["resources", "accesses"])
def test_policy_analyzer_missing_state_on_incomplete_result_is_not_trusted(section):
    result = policy_analysis_result(fully_explored=False)
    del result["accessControlLists"][0][section][0]["analysisState"]

    properties = collect_one(
        iam_analysis=policy_analysis_response(result, fully_explored=False)
    ).properties

    assert properties["iam_policy_analysis_status"] == "unrecognized"
    assert properties["iam_policy_analysis"]["fully_explored"] is False
    assert properties["iam_policy_analysis"]["public_grants"] == []


def test_policy_analyzer_rejects_state_with_failure_cause_and_default_code():
    result = policy_analysis_result()
    result["accessControlLists"][0]["resources"][0]["analysisState"] = {
        "cause": "The resource could not be analyzed."
    }

    properties = collect_one(iam_analysis=policy_analysis_response(result)).properties

    assert properties["iam_policy_analysis_status"] == "unrecognized"
    assert properties["iam_policy_analysis"]["fully_explored"] is False
    assert properties["iam_policy_analysis"]["public_grants"] == []


# Existing object ACL inventory


def object_record(name, principal=None, role="READER", generation="123"):
    acl = []

    if principal is not None:
        acl.append({"entity": principal, "role": role})

    return {"name": name, "generation": generation, "acl": acl}


def test_existing_object_acls_are_collected_with_full_version_listing():
    object_page = {
        "kind": "storage#objects",
        "items": [object_record("public.txt", "allUsers")],
    }
    collector, transport = make_collector(routes(bucket(), object_acls=object_page))
    [resource] = collector.collect()

    assert resource.properties["object_acl_public_entries"] == [
        {
            "object": "public.txt",
            "generation": "123",
            "entity": "allUsers",
            "role": "READER",
        }
    ]
    assert resource.properties["object_acls_status"] == "available"

    [query] = [
        query for _, path, query in transport.requests if path == f"{LIST}/bucket-a/o"
    ]
    assert query["projection"] == ["full"]
    assert query["versions"] == ["true"]
    assert query["maxResults"] == ["1000"]


def test_object_acl_listing_paginates_all_object_generations():
    def pages(query):
        if query.get("pageToken") == ["next"]:
            return {
                "kind": "storage#objects",
                "items": [
                    object_record(
                        "second.txt",
                        "allAuthenticatedUsers",
                        generation="2",
                    )
                ],
            }
        return {
            "kind": "storage#objects",
            "items": [object_record("first.txt", "allUsers", generation="1")],
            "nextPageToken": "next",
        }

    collector, transport = make_collector(routes(bucket(), object_acls=pages))
    [resource] = collector.collect()

    assert resource.properties["object_acl_object_count"] == 2
    assert resource.properties["object_acl_page_count"] == 2
    assert len(resource.properties["object_acl_public_entries"]) == 2

    queries = [
        query for _, path, query in transport.requests if path == f"{LIST}/bucket-a/o"
    ]
    assert len(queries) == 2
    assert queries[1]["pageToken"] == ["next"]


def test_public_object_acl_is_preserved_when_a_later_page_fails():
    def pages(query):
        if "pageToken" in query:
            return (403, {})
        return {
            "kind": "storage#objects",
            "items": [object_record("public.txt", "allUsers")],
            "nextPageToken": "next",
        }

    collector, _ = make_collector(routes(bucket(), object_acls=pages))
    [resource] = collector.collect()

    assert resource.properties["object_acls_status"] == "partial_access_denied"
    assert resource.properties["object_acl_public_entries"][0]["object"] == (
        "public.txt"
    )
    result = scan_resources_detailed([resource])
    assert any(f.rule_id == "GCPSTORAGE002" for f in result.findings)
    acl_assessment = next(
        item for item in result.assessments if item.rule_id == "GCPSTORAGE002"
    )
    assert acl_assessment.status == AssessmentStatus.FAIL
    assert acl_assessment.reason is not None


def test_object_acl_listing_without_acl_property_is_not_complete():
    properties = collect_one(
        object_acls={"kind": "storage#objects", "items": [{"name": "no-acl.txt"}]}
    ).properties

    assert properties["object_acls_status"] == "unrecognized"
    assert properties["object_acl_public_entries"] == []


def test_unknown_object_acl_role_is_preserved_as_unrecognized_evidence():
    properties = collect_one(
        object_acls={
            "kind": "storage#objects",
            "items": [object_record("future.txt", "allUsers", role="FUTURE_ROLE")],
        }
    ).properties

    assert properties["object_acls_status"] == "unrecognized"
    assert properties["object_acl_unknown_role_count"] == 1
    assert properties["object_acl_public_entries"] == []


def test_public_object_acl_survives_another_malformed_entry_on_the_same_page():
    properties = collect_one(
        object_acls={
            "kind": "storage#objects",
            "items": [
                object_record("public.txt", "allUsers"),
                {"name": "malformed.txt"},
            ],
        }
    ).properties

    assert properties["object_acls_status"] == "unrecognized"
    assert properties["object_acl_public_entries"][0]["object"] == "public.txt"


def test_uniform_bucket_level_access_skips_existing_object_acl_listing():
    collector, transport = make_collector(routes(bucket(uniform=True)))
    [resource] = collector.collect()

    assert resource.properties["object_acls_status"] == "not_applicable"
    assert resource.properties["object_acl_public_entries"] == []
    assert f"{LIST}/bucket-a/o" not in [path for _, path, _ in transport.requests]


def test_repeated_object_page_token_stops_enumeration():
    def pages(query):
        return {
            "kind": "storage#objects",
            "items": [],
            "nextPageToken": "same",
        }

    properties = collect_one(object_acls=pages).properties

    assert properties["object_acls_status"] == "partial_invalid_response"
    assert any(
        item["source"] == "object_acls" and item["error"] == "RepeatedPageToken"
        for item in properties["collection_errors"]
    )
