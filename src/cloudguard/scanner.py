import ipaddress
from collections.abc import Callable
from dataclasses import dataclass

from cloudguard.models import (
    AssessmentStatus,
    CloudResource,
    Finding,
    RuleAssessment,
    ScanResult,
)
from cloudguard.rules.azure_storage import (
    check_azure_https_evidence,
    check_azure_https_only_disabled,
    check_azure_network_evidence,
    check_azure_public_blob_access,
    check_azure_public_blob_evidence,
    check_azure_tls_evidence,
    check_azure_unrestricted_network_access,
    check_azure_weak_tls,
)
from cloudguard.rules.database import check_public_database_access
from cloudguard.rules.gcp_storage import (
    check_gcp_acl_evidence,
    check_gcp_iam_evidence,
    check_gcp_public_acl_access,
    check_gcp_public_iam_access,
)
from cloudguard.rules.iam import (
    check_broad_iam_permissions,
    check_wildcard_iam_permissions,
)
from cloudguard.rules.logging import check_audit_logging_disabled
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

RuleCheck = Callable[[CloudResource], Finding | None]
EvidenceCheck = Callable[[CloudResource], str | None]


@dataclass(frozen=True)
class RuleDefinition:
    """Define a security rule and its evidence requirements."""

    rule_id: str
    check: RuleCheck
    evidence_check: EvidenceCheck


def _require_boolean_property(
    resource: CloudResource,
    property_name: str,
    description: str,
) -> str | None:
    """Verify that a required boolean configuration was collected."""

    if not isinstance(resource.properties, dict):
        return f"{description} could not be assessed: properties are unavailable."

    value = resource.properties.get(property_name)

    if type(value) is not bool:
        return f"{description} could not be assessed: valid evidence is unavailable."

    return None


def _check_storage_encryption_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify evidence for default storage encryption."""

    if not isinstance(resource.properties, dict):
        return "Storage encryption evidence is unavailable."

    encryption = resource.properties.get("encryption")

    if type(encryption) is bool:
        return None

    if isinstance(encryption, dict):
        new_object_default = encryption.get("new_object_default")

        if isinstance(new_object_default, dict) and new_object_default.get(
            "status"
        ) in ("enabled", "disabled"):
            return None

    return "Default storage encryption could not be established."


def _check_environment_tag_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify that resource tags were successfully collected."""

    if not isinstance(resource.properties, dict):
        return "Tag collection evidence is unavailable."

    collection_status = resource.properties.get(
        "tag_collection_status",
        "available",
    )

    if collection_status != "available":
        return "Resource tags could not be collected successfully."

    if not isinstance(resource.tags, dict):
        return "Resource tag data is invalid."

    return None


def _check_acl_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify that ACL details were successfully collected."""

    if not isinstance(resource.properties, dict):
        return "Storage ACL evidence is unavailable."

    acl_details = resource.properties.get("public_acl_details")

    if not isinstance(acl_details, list):
        return "Storage ACL details are unavailable."

    if not all(isinstance(grant, dict) for grant in acl_details):
        return "Some storage ACL entries could not be interpreted."

    return None


def _check_iam_policy_evidence(
    resource: CloudResource,
) -> str | None:
    """Verify that IAM policy effect and actions are available."""

    if not isinstance(resource.properties, dict):
        return "IAM policy properties are unavailable."

    effect = resource.properties.get("effect")
    actions = resource.properties.get("actions")

    if effect not in ("Allow", "Deny"):
        return "IAM policy effect is missing or invalid."

    if not isinstance(actions, list) or not actions:
        return "IAM policy actions are missing or invalid."

    if not all(isinstance(action, str) and action.strip() for action in actions):
        return "Some IAM policy actions are invalid."

    return None


def _check_inbound_rule_evidence(
    resource: CloudResource,
    *,
    require_port: bool,
) -> str | None:
    """Verify that inbound rules contain the evidence a network rule needs."""

    if not isinstance(resource.properties, dict):
        return "Security group properties are unavailable."

    if "inbound_rules" not in resource.properties:
        return "Inbound security group rules were not provided."

    inbound_rules = resource.properties["inbound_rules"]

    if not isinstance(inbound_rules, list):
        return "Inbound security group rules are invalid."

    for index, rule in enumerate(inbound_rules):
        if not isinstance(rule, dict):
            return f"Inbound rule {index} could not be interpreted."

        source = rule.get("source")

        if not isinstance(source, str) or not source.strip():
            return f"Inbound rule {index} has no valid source."

        try:
            ipaddress.ip_network(source.strip(), strict=False)
        except ValueError:
            return f"Inbound rule {index} has an unsupported source."

        if require_port:
            port = rule.get("port")

            if type(port) is not int or not 1 <= port <= 65535:
                return f"Inbound rule {index} has no valid port."

    return None


def _check_database_evidence(
    resource: CloudResource,
) -> str | None:
    return _require_boolean_property(
        resource,
        "public_access",
        "Database public-access configuration",
    )


def _check_logging_evidence(
    resource: CloudResource,
) -> str | None:
    return _require_boolean_property(
        resource,
        "enabled",
        "Audit logging configuration",
    )


_RULES_BY_RESOURCE_TYPE = {
    "storage_bucket": (
        RuleDefinition(
            "STORAGE001",
            check_public_storage_access,
            lambda resource: _require_boolean_property(
                resource,
                "public_access",
                "Storage public-access configuration",
            ),
        ),
        RuleDefinition(
            "STORAGE002",
            check_storage_encryption,
            _check_storage_encryption_evidence,
        ),
        RuleDefinition(
            "STORAGE003",
            check_environment_tag,
            _check_environment_tag_evidence,
        ),
        RuleDefinition(
            "STORAGE004",
            check_broad_storage_acl_access,
            _check_acl_evidence,
        ),
    ),
    "azure_storage_account": (
        RuleDefinition(
            "AZSTORAGE001",
            check_azure_public_blob_access,
            check_azure_public_blob_evidence,
        ),
        RuleDefinition(
            "AZSTORAGE002",
            check_azure_unrestricted_network_access,
            check_azure_network_evidence,
        ),
        RuleDefinition(
            "AZSTORAGE003",
            check_azure_weak_tls,
            check_azure_tls_evidence,
        ),
        RuleDefinition(
            "AZSTORAGE004",
            check_azure_https_only_disabled,
            check_azure_https_evidence,
        ),
    ),
    "gcp_storage_bucket": (
        RuleDefinition(
            "GCPSTORAGE001",
            check_gcp_public_iam_access,
            check_gcp_iam_evidence,
        ),
        RuleDefinition(
            "GCPSTORAGE002",
            check_gcp_public_acl_access,
            check_gcp_acl_evidence,
        ),
    ),
    "iam_policy": (
        RuleDefinition(
            "IAM001",
            check_wildcard_iam_permissions,
            _check_iam_policy_evidence,
        ),
        RuleDefinition(
            "IAM002",
            check_broad_iam_permissions,
            _check_iam_policy_evidence,
        ),
    ),
    "security_group": (
        RuleDefinition(
            "NET001",
            check_unrestricted_inbound_access,
            lambda resource: _check_inbound_rule_evidence(
                resource,
                require_port=False,
            ),
        ),
        RuleDefinition(
            "NET002",
            check_exposed_management_services,
            lambda resource: _check_inbound_rule_evidence(
                resource,
                require_port=True,
            ),
        ),
    ),
    "audit_logging": (
        RuleDefinition(
            "LOG001",
            check_audit_logging_disabled,
            _check_logging_evidence,
        ),
    ),
    "database": (
        RuleDefinition(
            "DB001",
            check_public_database_access,
            _check_database_evidence,
        ),
    ),
}


# Preserve the existing rule registry for compatibility.
ALL_RULES = tuple(
    definition.check
    for definitions in _RULES_BY_RESOURCE_TYPE.values()
    for definition in definitions
)


def scan_resources_detailed(
    resources: list[CloudResource],
) -> ScanResult:
    """Scan resources and record findings and assessment outcomes."""

    if not isinstance(resources, list):
        raise TypeError("Resources must be provided as a list.")

    if not all(isinstance(resource, CloudResource) for resource in resources):
        raise TypeError("Every item in resources must be a CloudResource.")

    result = ScanResult()

    for resource in resources:
        definitions = _RULES_BY_RESOURCE_TYPE.get(
            resource.resource_type,
            (),
        )

        if not definitions:
            result.assessments.append(
                RuleAssessment(
                    rule_id="RESOURCE_TYPE_UNSUPPORTED",
                    resource_id=resource.id,
                    status=AssessmentStatus.NOT_ASSESSED,
                    reason=(
                        "No security rules are registered for resource type "
                        f"'{resource.resource_type}' from provider "
                        f"'{resource.provider}'."
                    ),
                )
            )
            continue

        for definition in definitions:
            finding = definition.check(resource)
            reason = definition.evidence_check(resource)

            if finding is not None:
                status = AssessmentStatus.FAIL
            elif reason is not None:
                status = AssessmentStatus.NOT_ASSESSED
            else:
                status = AssessmentStatus.PASS

            result.assessments.append(
                RuleAssessment(
                    rule_id=definition.rule_id,
                    resource_id=resource.id,
                    status=status,
                    reason=reason,
                )
            )

            if finding is not None:
                result.findings.append(finding)

    return result


def scan_resources(
    resources: list[CloudResource],
) -> list[Finding]:
    """Run security rules and return detected findings."""

    return scan_resources_detailed(resources).findings
