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

import re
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
CLOUD_ASSET_API_ENDPOINT = "https://cloudasset.googleapis.com"
RESOURCE_MANAGER_API_ENDPOINT = "https://cloudresourcemanager.googleapis.com"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
POLICY_ANALYSIS_PERMISSIONS = (
    "storage.objects.get",
    "storage.objects.list",
    "storage.objects.create",
    "storage.objects.update",
    "storage.objects.delete",
    "storage.objects.getIamPolicy",
    "storage.objects.setIamPolicy",
)
OBJECT_LIST_MAX_RESULTS = 1000
MAX_RESOURCE_HIERARCHY_DEPTH = 10

# Limits for per-bucket reads. Bucket listing keeps the SDK's default retry.
READ_DEADLINE_SECONDS = 30
REQUEST_TIMEOUT_SECONDS = 10
POLICY_ANALYSIS_TIMEOUT_SECONDS = 30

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
OBJECT_ACL_ROLES = ("OWNER", "READER")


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


def _analysis_state_is_ok(
    value: object,
    *,
    result_fully_explored: bool,
) -> bool:
    """Return whether a Policy Analyzer resource/access state is successful.

    The REST API's successful response example omits ``analysisState`` on
    resource and access entries while marking the containing analysis result
    ``fullyExplored``. When the message is omitted, rely on that per-result
    completion flag. If a state message is present, an omitted enum code means
    the protobuf default ``google.rpc.Code.OK``.
    """

    if value is None:
        return result_fully_explored

    if not isinstance(value, dict):
        return False

    cause = value.get("cause")

    if cause not in (None, ""):
        return False

    if "code" not in value:
        return True

    return value.get("code") == "OK"


def _analysis_resource_matches(full_name: str, target_resource: str) -> bool:
    """Match the canonical bucket name and the legacy Storage resource form."""

    if full_name == target_resource:
        return True

    prefix = "//storage.googleapis.com/"

    if not target_resource.startswith(prefix):
        return False

    bucket_name = target_resource.removeprefix(prefix)

    return full_name == f"{prefix}projects/_/buckets/{bucket_name}"


def _validate_policy_analysis(
    body: object,
    target_resource: str,
) -> tuple[dict, str]:
    """Validate Policy Analyzer output while preserving confirmed public grants.

    Incomplete analysis is returned as ``unrecognized`` rather than discarded.
    A positive result is retained only when the matching resource, permission,
    and principal have successful analysis states.
    """

    if not isinstance(body, dict):
        raise EvidenceError("Policy Analyzer response is not an object.")

    main = body.get("mainAnalysis")

    if not isinstance(main, dict):
        raise EvidenceError("Policy Analyzer response has no main analysis.")

    results = main.get("analysisResults")

    if not isinstance(results, list):
        raise EvidenceError("Policy Analyzer analysis results are invalid.")

    complete = body.get("fullyExplored") is True
    complete = complete and main.get("fullyExplored") is True

    non_critical_errors = main.get("nonCriticalErrors", [])

    if not isinstance(non_critical_errors, list):
        complete = False
        non_critical_errors = ["invalid_non_critical_errors"]
    elif non_critical_errors:
        complete = False

    public_grants = []
    conditional_public_grants = []

    for result in results:
        if not isinstance(result, dict):
            complete = False
            continue

        result_fully_explored = result.get("fullyExplored") is True

        if not result_fully_explored:
            complete = False

        attached_resource = _text(result.get("attachedResourceFullName"))

        if attached_resource is None:
            complete = False

        try:
            binding = _validate_binding(result.get("iamBinding"))
        except EvidenceError:
            complete = False
            continue

        principals = sorted(set(binding["members"]) & set(PUBLIC_PRINCIPALS))

        if not principals:
            continue

        raw_acls = result.get("accessControlLists")

        if not isinstance(raw_acls, list) or not raw_acls:
            complete = False
            continue

        matching_access = False
        matching_permissions = set()
        condition_evaluations = set()

        for acl in raw_acls:
            if not isinstance(acl, dict):
                complete = False
                continue

            resources = acl.get("resources")
            accesses = acl.get("accesses")

            if not isinstance(resources, list) or not resources:
                complete = False
                continue

            if not isinstance(accesses, list) or not accesses:
                complete = False
                continue

            resource_matches = False

            for resource in resources:
                if not isinstance(resource, dict):
                    complete = False
                    continue

                full_name = _text(resource.get("fullResourceName"))

                if full_name is None or not _analysis_state_is_ok(
                    resource.get("analysisState"),
                    result_fully_explored=result_fully_explored,
                ):
                    complete = False
                    continue

                if _analysis_resource_matches(full_name, target_resource):
                    resource_matches = True

            acl_matching_permissions = set()

            for access in accesses:
                if not isinstance(access, dict):
                    complete = False
                    continue

                permission = _text(access.get("permission"))

                if permission is None or not _analysis_state_is_ok(
                    access.get("analysisState"),
                    result_fully_explored=result_fully_explored,
                ):
                    complete = False
                    continue

                if permission in POLICY_ANALYSIS_PERMISSIONS:
                    acl_matching_permissions.add(permission)

            if resource_matches and acl_matching_permissions:
                matching_access = True
                matching_permissions.update(acl_matching_permissions)

                if binding["condition"] is not None:
                    condition = acl.get("conditionEvaluation")
                    evaluation = (
                        condition.get("evaluationValue")
                        if isinstance(condition, dict)
                        else None
                    )

                    if evaluation in ("TRUE", "FALSE", "CONDITIONAL"):
                        condition_evaluations.add(evaluation)
                    else:
                        condition_evaluations.add("CONDITIONAL")

        if not matching_access:
            # A result that cannot be tied to the selected bucket and requested
            # permissions must not be treated as proof of no public access.
            complete = False
            continue

        grant_details = {
            "role": binding["role"],
            "attached_resource": attached_resource,
            "permissions": sorted(matching_permissions),
        }

        if binding["condition"] is None or "TRUE" in condition_evaluations:
            for principal in principals:
                public_grants.append({"principal": principal, **grant_details})
        elif "CONDITIONAL" in condition_evaluations:
            for principal in principals:
                conditional_public_grants.append(
                    {"principal": principal, **grant_details}
                )

    evidence = {
        "scope": None,
        "fully_explored": complete,
        "non_critical_error_count": len(non_critical_errors),
        "public_grants": public_grants,
        "conditional_public_grants": conditional_public_grants,
    }

    status = "available" if complete else "unrecognized"

    return evidence, status


def _validate_object_acl_page(body: object) -> tuple[dict, str]:
    """Validate one objects.list page and retain confirmed public ACL grants.

    A malformed entry makes the page unrecognized, but does not discard valid
    public ACL entries already observed on the same page.
    """

    if not isinstance(body, dict) or body.get("kind") != "storage#objects":
        raise EvidenceError("Object listing response has an invalid kind.")

    items = body.get("items", [])

    if not isinstance(items, list):
        raise EvidenceError("Object listing items are not a list.")

    public_entries = []
    unknown_roles = 0
    unrecognized = False

    for item in items:
        if not isinstance(item, dict) or _text(item.get("name")) is None:
            unrecognized = True
            continue

        acl = item.get("acl")

        if not isinstance(acl, list):
            unrecognized = True
            continue

        generation = item.get("generation")

        if generation is not None and not (
            isinstance(generation, (str, int)) and str(generation).isdigit()
        ):
            unrecognized = True
            continue

        for entry in acl:
            if (
                not isinstance(entry, dict)
                or not _is_entity(entry.get("entity"))
                or _text(entry.get("role")) is None
            ):
                unrecognized = True
                continue

            role = entry["role"]

            if role not in OBJECT_ACL_ROLES:
                unknown_roles += 1
                unrecognized = True
                continue

            if entry["entity"] in PUBLIC_PRINCIPALS:
                public_entries.append(
                    {
                        "object": item["name"],
                        "generation": (
                            str(generation) if generation is not None else None
                        ),
                        "entity": entry["entity"],
                        "role": role,
                    }
                )

    page_token = body.get("nextPageToken")

    if page_token is not None and _text(page_token) is None:
        raise EvidenceError("Object listing page token is invalid.")

    return (
        {
            "public_entries": public_entries,
            "object_count": len(items),
            "next_page_token": page_token,
            "unknown_role_count": unknown_roles,
        },
        "unrecognized" if unrecognized else "available",
    )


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
    except api_exceptions.TooManyRequests as exc:
        # HTTP 429 responses are TooManyRequests; ResourceExhausted is the
        # gRPC-specific subclass. Catching the shared HTTP base handles both.
        status, error = "quota_exceeded", exc
    except api_exceptions.GoogleAPICallError as exc:
        status, error = "api_error", exc
    except api_exceptions.RetryError as exc:
        if isinstance(exc.cause, auth_exceptions.GoogleAuthError):
            raise exc.cause from exc

        status, error = "api_error", exc

        if isinstance(exc.cause, api_exceptions.TooManyRequests):
            status = "quota_exceeded"
        elif isinstance(exc.cause, (*network_errors, ConnectionError)):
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
        *,
        organization_id: str | None = None,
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

        if organization_id is not None and (
            not isinstance(organization_id, str)
            or re.fullmatch(r"[0-9]{1,20}", organization_id.strip()) is None
        ):
            raise ValueError("organization_id must be a numeric GCP organization ID.")

        self.organization_id = (
            organization_id.strip() if organization_id is not None else None
        )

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
            storage_scopes = (
                [storage.Client.SCOPE]
                if isinstance(storage.Client.SCOPE, str)
                else list(storage.Client.SCOPE)
            )
            scopes = list(dict.fromkeys([*storage_scopes, CLOUD_PLATFORM_SCOPE]))
            credentials, _ = google.auth.default(scopes=scopes)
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

        if self.organization_id is None:
            organization_scope_evidence = (False, "not_applicable", None)
        else:
            project_numbers = {_text(item.get("projectNumber")) for item in raw_buckets}

            if (
                len(project_numbers) != 1
                or None in project_numbers
                or re.fullmatch(r"[0-9]{1,20}", next(iter(project_numbers), "")) is None
            ):
                organization_scope_evidence = (
                    False,
                    "unrecognized",
                    (
                        "Bucket listing did not return one consistent numeric "
                        "projectNumber."
                    ),
                )
            else:
                project_number = next(iter(project_numbers))
                scope_verified, scope_status, scope_error = _read(
                    lambda: self._validate_organization_scope(project_number)
                )
                organization_scope_evidence = (
                    scope_verified is True,
                    scope_status,
                    scope_error,
                )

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
            self._normalize_bucket(
                item,
                project_policy_evidence,
                organization_scope_evidence,
            )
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

    def _get_resource_manager_json(self, path: str) -> object:
        """GET a Cloud Resource Manager v3 resource."""

        from google.api_core import exceptions as api_exceptions

        url = f"{RESOURCE_MANAGER_API_ENDPOINT}/v3/{path}"
        response = self.session.request("GET", url, timeout=REQUEST_TIMEOUT_SECONDS)

        if response.status_code != 200:
            raise api_exceptions.from_http_response(response)

        return response.json()

    def _validate_organization_scope(self, project_number: str) -> tuple[bool, str]:
        """Verify that the selected project is below the requested organization.

        Policy Analyzer scopes include only the scope resource and its
        descendants. A successful but unrelated organization query must never
        be treated as evidence that the project has no public grants.
        """

        if re.fullmatch(r"[0-9]{1,20}", project_number) is None:
            raise EvidenceError("Bucket listing returned an invalid project number.")

        project = self._get_resource_manager_json(
            f"projects/{quote(project_number, safe='')}"
        )

        if (
            not isinstance(project, dict)
            or project.get("projectId") != self.project_id
            or project.get("name") != f"projects/{project_number}"
        ):
            raise EvidenceError(
                "Cloud Resource Manager returned an unexpected project."
            )

        parent = _text(project.get("parent"))
        visited = set()

        for _ in range(MAX_RESOURCE_HIERARCHY_DEPTH):
            if parent is None:
                return False, "unrecognized"

            if parent.startswith("organizations/"):
                if parent == f"organizations/{self.organization_id}":
                    return True, "available"
                return False, "unrecognized"

            if not parent.startswith("folders/"):
                raise EvidenceError("Project hierarchy contains an invalid parent.")

            if parent in visited:
                raise EvidenceError(
                    "Cloud Resource Manager returned a hierarchy cycle."
                )

            visited.add(parent)
            folder_id = parent.removeprefix("folders/")

            if re.fullmatch(r"[0-9]{1,20}", folder_id) is None:
                raise EvidenceError(
                    "Cloud Resource Manager returned an invalid folder ID."
                )

            folder = self._get_resource_manager_json(f"folders/{folder_id}")

            if not isinstance(folder, dict) or folder.get("name") != parent:
                raise EvidenceError(
                    "Cloud Resource Manager returned an unexpected folder."
                )

            parent = _text(folder.get("parent"))

        raise EvidenceError("Project hierarchy exceeded the supported depth.")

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

    def _get_policy_analysis(self, bucket_name: str) -> object:
        """Run a bucket-scoped Cloud Asset IAM analysis using the REST API."""

        from google.api_core import exceptions as api_exceptions

        scope = (
            f"organizations/{self.organization_id}"
            if self.organization_id is not None
            else f"projects/{self.project_id}"
        )
        url = f"{CLOUD_ASSET_API_ENDPOINT}/v1/{quote(scope, safe='/')}:analyzeIamPolicy"
        params = {
            "analysisQuery.resourceSelector.fullResourceName": (
                f"//storage.googleapis.com/{bucket_name}"
            ),
            "analysisQuery.accessSelector.permissions": list(
                POLICY_ANALYSIS_PERMISSIONS
            ),
        }

        # Do not retry quota responses: Policy Analyzer has a small daily
        # analysis allowance in some organizations. The HTTP read is idempotent
        # and is bounded by a dedicated timeout.
        response = self.session.request(
            "GET",
            url,
            params=params,
            timeout=POLICY_ANALYSIS_TIMEOUT_SECONDS,
        )

        if response.status_code != 200:
            raise api_exceptions.from_http_response(response)

        return response.json()

    def _collect_object_acls(self, bucket_name: str) -> tuple[dict, str, str | None]:
        """Enumerate every object generation and retain public ACL entries.

        Each page is independently validated. If a later page fails, previously
        confirmed public grants are retained while the overall evidence status
        records the incomplete enumeration.
        """

        public_entries = []
        object_count = 0
        page_count = 0
        unknown_role_count = 0
        page_token = None
        seen_tokens = set()
        status = "available"
        error = None

        while True:
            if page_token is not None:
                if page_token in seen_tokens:
                    status = "partial_invalid_response"
                    error = "RepeatedPageToken"
                    break

                seen_tokens.add(page_token)

            params = {
                "projection": "full",
                "versions": "true",
                "maxResults": OBJECT_LIST_MAX_RESULTS,
            }

            if page_token is not None:
                params["pageToken"] = page_token

            page, page_status, page_error = _read(
                lambda params=params: _validate_object_acl_page(
                    self._get_json(bucket_name, "o", params)
                )
            )

            if page_error is not None:
                status = f"partial_{page_status}" if page_count else page_status
                error = page_error
                break

            page_count += 1
            public_entries.extend(page["public_entries"])
            object_count += page["object_count"]
            unknown_role_count += page["unknown_role_count"]

            if page_status != "available":
                status = "unrecognized"

            page_token = page["next_page_token"]

            if page_token is None:
                break

        return (
            {
                "public_entries": public_entries,
                "object_count": object_count,
                "page_count": page_count,
                "unknown_role_count": unknown_role_count,
            },
            status,
            error,
        )

    def _normalize_bucket(
        self,
        raw: dict,
        project_policy_evidence: tuple[bool | None, str, str | None] | None = None,
        organization_scope_evidence: tuple[bool, str, str | None] = (
            False,
            "not_applicable",
            None,
        ),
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

        (
            organization_scope_verified,
            organization_scope_status,
            organization_scope_error,
        ) = organization_scope_evidence

        if organization_scope_error is not None:
            errors.append(
                {
                    "source": "organization_scope_verification",
                    "status": organization_scope_status,
                    "error": organization_scope_error,
                }
            )
        elif (
            self.organization_id is not None
            and organization_scope_status != "available"
        ):
            errors.append(
                {
                    "source": "organization_scope_verification",
                    "status": organization_scope_status,
                    "error": (
                        "The project could not be verified under the requested "
                        "organization."
                    ),
                }
            )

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

        if self.organization_id is not None and not organization_scope_verified:
            analysis = None
            analysis_status = "scope_unverified"
        else:
            analysis, analysis_status = read(
                "iam_policy_analysis",
                lambda: _validate_policy_analysis(
                    self._get_policy_analysis(name),
                    f"//storage.googleapis.com/{name}",
                ),
            )

        if isinstance(analysis, dict):
            analysis["scope"] = (
                f"organizations/{self.organization_id}"
                if self.organization_id is not None
                else f"projects/{self.project_id}"
            )
            analysis["scope_type"] = (
                "organization" if self.organization_id is not None else "project"
            )
            analysis["organization_scope_verified"] = organization_scope_verified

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

        if uniform is True:
            object_acl_evidence = {
                "public_entries": [],
                "object_count": 0,
                "page_count": 0,
                "unknown_role_count": 0,
            }
            object_acl_status = "not_applicable"
            object_acl_error = None
        else:
            object_acl_evidence, object_acl_status, object_acl_error = (
                self._collect_object_acls(name)
            )

            if object_acl_error is not None:
                errors.append(
                    {
                        "source": "object_acls",
                        "status": object_acl_status,
                        "error": object_acl_error,
                    }
                )

        if analysis is None:
            analysis = {
                "scope": (
                    f"organizations/{self.organization_id}"
                    if self.organization_id is not None
                    else f"projects/{self.project_id}"
                ),
                "scope_type": (
                    "organization" if self.organization_id is not None else "project"
                ),
                "organization_scope_verified": organization_scope_verified,
                "fully_explored": False,
                "non_critical_error_count": 0,
                "public_grants": [],
                "conditional_public_grants": [],
            }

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
            "iam_policy_analysis": analysis,
            "iam_policy_analysis_status": analysis_status,
            "organization_scope_verified": organization_scope_verified,
            "organization_scope_status": organization_scope_status,
            "bucket_acl": bucket_acl,
            "bucket_acl_status": bucket_acl_status,
            "default_object_acl": default_acl,
            "default_object_acl_status": default_acl_status,
            "object_acl_public_entries": object_acl_evidence["public_entries"],
            "object_acls_status": object_acl_status,
            "object_acl_object_count": object_acl_evidence["object_count"],
            "object_acl_page_count": object_acl_evidence["page_count"],
            "object_acl_unknown_role_count": object_acl_evidence["unknown_role_count"],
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
