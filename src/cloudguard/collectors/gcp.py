"""Collect Google Cloud Storage bucket configuration evidence.

The collector records what Google returned and whether it could be read. It does
not decide whether a bucket is public or secure. Every evidence source has a
``*_status`` property, and ``None`` always means "not known".

Statuses:

* ``available``: the value was returned and understood.
* ``not_returned``: the response did not include the field.
* ``unrecognized``: the evidence is preserved, but contains something this
  collector does not expect, such as a condition on a public IAM binding or an
  unknown ACL role.
* ``empty_unconfirmed``: an ACL response had no ``items`` field. An explicit
  empty list is ``available``.
* ``not_applicable``: ACLs are disabled by uniform bucket-level access.
* ``access_denied``, ``not_found``, ``api_error``, ``network_error`` and
  ``invalid_response``: the read failed.
* ``not_collected``: project-level policy evidence was not supplied to a direct
  normalization call.

Bucket metadata comes from the SDK's listing pages (``Page.raw_page``). IAM and
ACL responses are read from the documented JSON API with google-auth's
``AuthorizedSession``, because the SDK's policy and ACL objects discard parts of
a response before it can be validated.
"""

from collections.abc import Callable
from urllib.parse import quote

from cloudguard.collectors.base import BaseCollector
from cloudguard.models import CloudResource

RESOURCE_TYPE = "gcp_storage_bucket"
PUBLIC_ACCESS_PREVENTION_VALUES = ("enforced", "inherited")
PUBLIC_PRINCIPALS = ("allUsers", "allAuthenticatedUsers")
IAM_POLICY_VERSION = 3
PUBLIC_ACCESS_PREVENTION_CONSTRAINT = "storage.publicAccessPrevention"
ORG_POLICY_API_ENDPOINT = "https://orgpolicy.googleapis.com"

# Limits for per-bucket reads. Bucket listing keeps the SDK's default retry.
READ_DEADLINE_SECONDS = 30
REQUEST_TIMEOUT_SECONDS = 10

ACL_ENTITY_PREFIXES = ("user-", "group-", "domain-", "project-")

# Evidence source: (path below the bucket, response kind, documented roles).
ACL_SOURCES = {
    "bucket_acl": (
        "acl",
        "storage#bucketAccessControls",
        ("OWNER", "READER", "WRITER"),
    ),
    "default_object_acl": (
        "defaultObjectAcl",
        "storage#objectAccessControls",
        ("OWNER", "READER"),
    ),
}


class EvidenceError(Exception):
    """A provider response failed validation."""


def _text(value: object) -> str | None:
    """Return a non-blank string, or None."""

    if isinstance(value, str) and value.strip():
        return value

    return None


def _text_field(raw: dict, key: str) -> tuple[str | None, str]:
    """Read an optional string field from raw bucket metadata."""

    if key not in raw:
        return None, "not_returned"

    value = _text(raw[key])

    return value, "available" if value is not None else "invalid_response"


def _nested(raw: dict, *keys: str) -> tuple[object, str]:
    """Read a nested metadata field without inventing a default."""

    value: object = raw

    for key in keys:
        if not isinstance(value, dict):
            return None, "invalid_response"

        if key not in value:
            return None, "not_returned"

        value = value[key]

    return value, "available"


def _boolean_field(raw: dict, *keys: str) -> tuple[bool | None, str]:
    value, status = _nested(raw, *keys)

    if status == "available" and type(value) is not bool:
        return None, "invalid_response"

    return value, status


def _public_access_prevention(raw: dict) -> tuple[str | None, str]:
    value, status = _nested(raw, "iamConfiguration", "publicAccessPrevention")

    if status != "available":
        return None, status

    if _text(value) is None:
        return None, "invalid_response"

    if value not in PUBLIC_ACCESS_PREVENTION_VALUES:
        return value, "unrecognized"

    return value, "available"


def _validate_effective_public_access_prevention_policy(
    body: object,
) -> tuple[bool | None, str]:
    """Validate the evaluated project policy for Cloud Storage public access.

    The effective-policy API evaluates inherited organization, folder and
    project policies. A boolean constraint has one unconditional effective
    rule. An empty rule list means the constraint is not enforced; Google's
    Cloud Storage documentation states that public access prevention does not
    apply when the constraint is unset throughout the hierarchy.
    """

    if not isinstance(body, dict):
        raise EvidenceError("Effective organization policy is not an object.")

    spec = body.get("spec")

    if not isinstance(spec, dict):
        raise EvidenceError("Effective organization policy has no valid spec.")

    reset = spec.get("reset", False)

    if type(reset) is not bool:
        raise EvidenceError("Effective organization policy reset flag is invalid.")

    if reset:
        # The REST API represents an empty rules list and false inheritance
        # with omitted fields as well as explicit default values.
        rules = spec.get("rules", [])

        if not isinstance(rules, list) or rules:
            raise EvidenceError(
                "Reset organization policy must have an empty rules list."
            )

        inherit_from_parent = spec.get("inheritFromParent", False)

        if type(inherit_from_parent) is not bool:
            raise EvidenceError(
                "Reset organization policy inheritance flag is invalid."
            )

        if inherit_from_parent:
            raise EvidenceError(
                "Reset organization policy must not inherit from its parent."
            )

        # Reset restores the constraint's default behavior. For this Cloud
        # Storage constraint, the default does not enforce public access
        # prevention.
        return False, "available"

    rules = spec.get("rules")

    if not isinstance(rules, list):
        raise EvidenceError("Effective organization policy rules are invalid.")

    if not rules:
        return False, "available"

    if len(rules) != 1 or not isinstance(rules[0], dict):
        return None, "unrecognized"

    rule = rules[0]

    # getEffectivePolicy returns evaluated rules. Conditions should already
    # have been evaluated and removed by the service.
    if rule.get("condition") is not None:
        return None, "unrecognized"

    enforced = rule.get("enforce")

    if type(enforced) is not bool:
        raise EvidenceError("Effective organization policy has no boolean rule.")

    return enforced, "available"


def _encryption(raw: dict) -> tuple[dict | None, str]:
    """Record the default encryption settings exactly as configured.

    A missing block is not a weakness: Google encrypts data at rest by default.
    """

    if "encryption" not in raw:
        return None, "not_returned"

    value = raw["encryption"]

    if not isinstance(value, dict):
        return None, "invalid_response"

    key_name = value.get("defaultKmsKeyName")

    if key_name is not None and _text(key_name) is None:
        return None, "invalid_response"

    return {"default_kms_key_name": key_name, "raw": dict(value)}, "available"


def _is_principal(member: object) -> bool:
    # Every principal other than the two public ones has a "type:value" form.
    return isinstance(member, str) and (member in PUBLIC_PRINCIPALS or ":" in member)


def _validate_binding(binding: object) -> dict:
    if not isinstance(binding, dict):
        raise EvidenceError("IAM binding is not an object.")

    role = _text(binding.get("role"))
    members = binding.get("members")

    if role is None or not isinstance(members, list) or not members:
        raise EvidenceError("IAM binding has no role or members.")

    if not all(map(_is_principal, members)):
        raise EvidenceError("IAM binding has an invalid member.")

    condition = binding.get("condition")

    if condition is not None:
        if not isinstance(condition, dict) or not _text(condition.get("expression")):
            raise EvidenceError("IAM condition is invalid.")

    return {"role": role, "members": sorted(set(members)), "condition": condition}


def _validate_policy(body: object) -> tuple[dict, str]:
    """Validate a raw bucket IAM policy and return it with its status."""

    # Bucket policies carry an etag. Without one, a response with no bindings
    # must not be read as "nobody has access".
    if not isinstance(body, dict) or _text(body.get("etag")) is None:
        raise EvidenceError("IAM policy response has no etag.")

    version = body.get("version")
    raw_bindings = body.get("bindings", [])

    if version is not None and type(version) is not int:
        raise EvidenceError("IAM policy version is invalid.")

    if not isinstance(raw_bindings, list):
        raise EvidenceError("IAM bindings are not a list.")

    bindings = [_validate_binding(item) for item in raw_bindings]

    # Google does not allow conditions on public principals.
    unexpected = any(
        item["condition"] is not None
        and not set(PUBLIC_PRINCIPALS).isdisjoint(item["members"])
        for item in bindings
    )

    return (
        {"version": version, "bindings": bindings},
        "unrecognized" if unexpected else "available",
    )


def _is_entity(entity: object) -> bool:
    if not isinstance(entity, str):
        return False

    return entity in PUBLIC_PRINCIPALS or any(
        entity.startswith(prefix) and len(entity) > len(prefix)
        for prefix in ACL_ENTITY_PREFIXES
    )


def _validate_acl(
    body: object, kind: str, roles: tuple[str, ...]
) -> tuple[list[dict[str, str]], str]:
    """Validate every raw ACL entry. One bad entry rejects the whole list."""

    if not isinstance(body, dict) or body.get("kind") != kind:
        raise EvidenceError("Response is not the expected ACL list.")

    if "items" not in body:
        return [], "empty_unconfirmed"

    if not isinstance(body["items"], list):
        raise EvidenceError("ACL items are not a list.")

    entries = []

    for item in body["items"]:
        if (
            not isinstance(item, dict)
            or not _is_entity(item.get("entity"))
            or _text(item.get("role")) is None
        ):
            raise EvidenceError("ACL entry is invalid.")

        entries.append({"entity": item["entity"], "role": item["role"]})

    entries.sort(key=lambda item: (item["entity"], item["role"]))
    known = all(item["role"] in roles for item in entries)

    return entries, "available" if known else "unrecognized"


def _read(
    operation: Callable[[], tuple[object, str]],
) -> tuple[object, str, str | None]:
    """Run one per-bucket read and classify an expected failure.

    Returns ``(value, status, error_type)``. Only API, transport and
    response-validation failures are handled. Authentication failures are
    raised because they affect the whole scan, and any other exception is a
    programming error that must stay visible.
    """

    from google.api_core import exceptions as api_exceptions
    from google.auth import exceptions as auth_exceptions
    from requests import exceptions as request_exceptions

    network_errors = (
        request_exceptions.ConnectionError,
        request_exceptions.Timeout,
        request_exceptions.ChunkedEncodingError,
        request_exceptions.ContentDecodingError,
    )

    try:
        value, status = operation()
        return value, status, None
    except (auth_exceptions.GoogleAuthError, api_exceptions.Unauthorized):
        raise
    except api_exceptions.Forbidden as exc:
        status, error = "access_denied", exc
    except api_exceptions.NotFound as exc:
        status, error = "not_found", exc
    except api_exceptions.GoogleAPICallError as exc:
        status, error = "api_error", exc
    except api_exceptions.RetryError as exc:
        if isinstance(exc.cause, auth_exceptions.GoogleAuthError):
            raise exc.cause from exc

        status, error = "api_error", exc

        if isinstance(exc.cause, (*network_errors, ConnectionError)):
            status = "network_error"
    except (EvidenceError, request_exceptions.JSONDecodeError) as exc:
        status, error = "invalid_response", exc
    except network_errors as exc:
        status, error = "network_error", exc

    return None, status, type(error).__name__


class GCPCollector(BaseCollector):
    """Collect Cloud Storage bucket evidence for one explicit project."""

    def __init__(
        self,
        project_id: str,
        storage_client=None,
        session=None,
        retry=None,
    ):
        """Initialize the collector.

        By default, Application Default Credentials are resolved once and shared
        by the storage client and the authorized HTTP session. To inject them,
        provide both ``storage_client`` and ``session``. ``retry`` replaces the
        retry policy for listing and for per-bucket reads.
        """

        if not isinstance(project_id, str) or not project_id.strip():
            raise ValueError("A valid GCP project ID is required.")

        if (storage_client is None) != (session is None):
            raise ValueError("Provide both storage_client and session, or neither.")

        self.project_id = project_id.strip()

        try:
            import google.auth
            from google.auth.transport.requests import AuthorizedSession
            from google.cloud import storage
            from google.cloud.storage.retry import DEFAULT_RETRY
        except ImportError as exc:
            raise RuntimeError(
                "GCP scanning requires the optional dependencies. "
                'Install them with: pip install -e ".[gcp]"'
            ) from exc

        if storage_client is None:
            credentials, _ = google.auth.default(scopes=storage.Client.SCOPE)
            storage_client = storage.Client(
                project=self.project_id, credentials=credentials
            )
            session = AuthorizedSession(credentials)

        self.storage_client = storage_client
        self.session = session
        self.list_retry = DEFAULT_RETRY if retry is None else retry
        self.read_retry = (
            DEFAULT_RETRY.with_timeout(READ_DEADLINE_SECONDS)
            if retry is None
            else retry
        )

    def collect(self) -> list[CloudResource]:
        """Return one resource per bucket in the selected project.

        A failure to list buckets is raised, so an incomplete discovery is
        never returned as a complete one. A failure to read one bucket's IAM
        policy or ACLs is recorded on that bucket and collection continues.
        """

        listing = self.storage_client.list_buckets(
            project=self.project_id,
            retry=self.list_retry,
        )
        raw_buckets = []

        for page in listing.pages:
            items = page.raw_page.get("items", [])

            if not isinstance(items, list) or not all(
                isinstance(item, dict) for item in items
            ):
                raise ValueError("GCP returned an invalid bucket list.")

            raw_buckets.extend(items)

        if not raw_buckets:
            return []

        # The effective policy is project-scoped, so collect it once and reuse
        # the same evaluated evidence for every bucket in this project.
        project_policy, project_policy_status, project_policy_error = _read(
            lambda: _validate_effective_public_access_prevention_policy(
                self._get_effective_public_access_prevention_policy()
            )
        )
        project_policy_evidence = (
            project_policy,
            project_policy_status,
            project_policy_error,
        )

        return [
            self._normalize_bucket(item, project_policy_evidence)
            for item in raw_buckets
        ]

    def _get_effective_public_access_prevention_policy(self) -> object:
        """GET the evaluated Storage PAP organization policy for this project."""

        from google.api_core import exceptions as api_exceptions

        resource_name = (
            f"projects/{self.project_id}/policies/{PUBLIC_ACCESS_PREVENTION_CONSTRAINT}"
        )
        url = (
            f"{ORG_POLICY_API_ENDPOINT}/v2/"
            f"{quote(resource_name, safe='/')}"
            ":getEffectivePolicy"
        )

        def request():
            response = self.session.request("GET", url, timeout=REQUEST_TIMEOUT_SECONDS)

            if response.status_code != 200:
                raise api_exceptions.from_http_response(response)

            return response.json()

        return self.read_retry(request)()

    def _get_json(self, name: str, path: str, params: dict | None = None) -> object:
        """GET one bucket sub-resource from the Cloud Storage JSON API."""

        from google.api_core import exceptions as api_exceptions

        url = (
            f"{self.storage_client.api_endpoint}/storage/v1/b/"
            f"{quote(name, safe='')}/{path}"
        )

        def request():
            response = self.session.request(
                "GET", url, params=params, timeout=REQUEST_TIMEOUT_SECONDS
            )

            if response.status_code != 200:
                raise api_exceptions.from_http_response(response)

            return response.json()

        return self.read_retry(request)()

    def _normalize_bucket(
        self,
        raw: dict,
        project_policy_evidence: tuple[bool | None, str, str | None] | None = None,
    ) -> CloudResource:
        # ``raw`` is one listing item. The SDK's Bucket properties substitute
        # defaults such as "inherited" and False for absent fields.
        name = _text(raw.get("name"))

        if name is None:
            raise ValueError("GCP returned a storage bucket without a valid name.")

        errors: list[dict[str, str]] = []

        if project_policy_evidence is None:
            project_prevention, project_prevention_status, project_prevention_error = (
                None,
                "not_collected",
                None,
            )
        else:
            (
                project_prevention,
                project_prevention_status,
                project_prevention_error,
            ) = project_policy_evidence

        if project_prevention_error is not None:
            errors.append(
                {
                    "source": "project_public_access_prevention_policy",
                    "status": project_prevention_status,
                    "error": project_prevention_error,
                }
            )

        def read(source: str, operation):
            value, status, error = _read(operation)

            if error is not None:
                errors.append({"source": source, "status": status, "error": error})

            return value, status

        location, location_status = _text_field(raw, "location")
        location_type, _ = _text_field(raw, "locationType")
        storage_class, storage_class_status = _text_field(raw, "storageClass")
        project_number, _ = _text_field(raw, "projectNumber")
        prevention, prevention_status = _public_access_prevention(raw)
        uniform, uniform_status = _boolean_field(
            raw, "iamConfiguration", "uniformBucketLevelAccess", "enabled"
        )
        versioning, versioning_status = _boolean_field(raw, "versioning", "enabled")
        encryption, encryption_status = _encryption(raw)
        labels, labels_status = _nested(raw, "labels")

        tags = {}

        if labels_status == "available":
            if isinstance(labels, dict) and all(
                isinstance(value, str) for value in labels.values()
            ):
                tags = dict(labels)
            else:
                labels_status = "invalid_response"

        policy, policy_status = read(
            "iam_policy",
            lambda: _validate_policy(
                self._get_json(
                    name,
                    "iam",
                    {"optionsRequestedPolicyVersion": IAM_POLICY_VERSION},
                )
            ),
        )

        def read_acl(source: str):
            if uniform is True:
                return None, "not_applicable"

            path, kind, roles = ACL_SOURCES[source]

            return read(
                source,
                lambda: _validate_acl(self._get_json(name, path), kind, roles),
            )

        bucket_acl, bucket_acl_status = read_acl("bucket_acl")
        default_acl, default_acl_status = read_acl("default_object_acl")

        properties = {
            "project_id": self.project_id,
            "project_number": project_number,
            "location_status": location_status,
            "location_type": location_type,
            "storage_class": storage_class,
            "storage_class_status": storage_class_status,
            "public_access_prevention": prevention,
            "public_access_prevention_status": prevention_status,
            "project_public_access_prevention": project_prevention,
            "project_public_access_prevention_status": project_prevention_status,
            "uniform_bucket_level_access": uniform,
            "uniform_bucket_level_access_status": uniform_status,
            "iam_policy": policy,
            "iam_policy_status": policy_status,
            "bucket_acl": bucket_acl,
            "bucket_acl_status": bucket_acl_status,
            "default_object_acl": default_acl,
            "default_object_acl_status": default_acl_status,
            "encryption": encryption,
            "encryption_status": encryption_status,
            "versioning_enabled": versioning,
            "versioning_status": versioning_status,
            "labels_status": labels_status,
            "collection_errors": errors,
        }

        return CloudResource(
            id=f"//storage.googleapis.com/projects/_/buckets/{name}",
            provider="gcp",
            resource_type=RESOURCE_TYPE,
            name=name,
            region=location or "unknown",
            properties=properties,
            tags=tags,
        )
