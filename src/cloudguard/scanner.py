from cloudguard.models import CloudResource, Finding
from cloudguard.rules.database import (
    check_public_database_access,
)
from cloudguard.rules.iam import (
    check_broad_iam_permissions,
    check_wildcard_iam_permissions,
)
from cloudguard.rules.logging import (
    check_audit_logging_disabled,
)
from cloudguard.rules.network import (
    check_exposed_management_services,
    check_unrestricted_inbound_access,
)
from cloudguard.rules.storage import (
    check_broad_storage_acl_access,
    check_environment_tag,
    check_public_storage_access,
    check_storage_encryption,
)

ALL_RULES = (
    check_public_storage_access,
    check_storage_encryption,
    check_environment_tag,
    check_broad_storage_acl_access,
    check_wildcard_iam_permissions,
    check_broad_iam_permissions,
    check_unrestricted_inbound_access,
    check_exposed_management_services,
    check_audit_logging_disabled,
    check_public_database_access,
)


def scan_resources(
    resources: list[CloudResource],
) -> list[Finding]:
    """Run all registered security rules against cloud resources."""

    if not isinstance(resources, list):
        raise TypeError("Resources must be provided as a list.")

    if not all(isinstance(resource, CloudResource) for resource in resources):
        raise TypeError("Every item in resources must be a CloudResource.")

    findings = []

    for resource in resources:
        for rule in ALL_RULES:
            finding = rule(resource)

            if finding is not None:
                findings.append(finding)

    return findings
