from cloudguard.models import CloudResource, Finding
from cloudguard.rules.storage import check_broad_storage_acl_access


def create_resource(
    bucket_ignore=False,
    account_evidence=None,
):
    return CloudResource(
        id="bucket-001",
        provider="aws",
        resource_type="storage_bucket",
        name="test-bucket",
        region="af-south-1",
        properties={
            "public_acl_details": [
                {
                    "grantee": "AllUsers",
                    "permission": "READ",
                }
            ],
            "block_public_access": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": bucket_ignore,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
            **(
                {}
                if account_evidence is None
                else {"account_block_public_access": account_evidence}
            ),
        },
    )


def test_account_ignore_public_acls_suppresses_acl_finding():
    resource = create_resource(
        account_evidence={
            "status": "configured",
            "configuration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_account_ignore_public_acls_false_does_not_suppress_finding():
    resource = create_resource(
        account_evidence={
            "status": "configured",
            "configuration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE004"
    assert finding.severity == "HIGH"
    assert "Neither bucket-level nor account-level" in finding.description


def test_unconfigured_account_settings_do_not_suppress_acl_finding():
    resource = create_resource(
        account_evidence={
            "status": "not_configured",
            "configuration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE004"


def test_unavailable_account_settings_do_not_suppress_acl_finding():
    resource = create_resource(
        account_evidence={
            "status": "unavailable",
            "configuration": None,
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE004"

    assert (
        "Account-level IgnorePublicAcls settings could not be inspected"
        in finding.description
    )

    assert "effective impact of these grants is unknown" in finding.description


def test_partial_account_settings_with_ignore_enabled_suppress_finding():
    resource = create_resource(
        account_evidence={
            "status": "unrecognized",
            "configuration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": None,
                "RestrictPublicBuckets": None,
            },
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_partial_account_settings_without_ignore_value_do_not_suppress():
    resource = create_resource(
        account_evidence={
            "status": "unrecognized",
            "configuration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": None,
                "BlockPublicPolicy": None,
                "RestrictPublicBuckets": None,
            },
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)

    assert (
        "Account-level IgnorePublicAcls configuration was incomplete"
        in finding.description
    )

    assert "effective impact of these grants is unknown" in finding.description


def test_bucket_ignore_public_acls_suppresses_finding_when_account_unavailable():
    resource = create_resource(
        bucket_ignore=True,
        account_evidence={
            "status": "unavailable",
            "configuration": None,
        },
    )

    finding = check_broad_storage_acl_access(resource)

    assert finding is None


def test_missing_account_evidence_does_not_suppress_finding():
    resource = create_resource()

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE004"

    assert (
        "Account-level IgnorePublicAcls evidence was not collected"
        in finding.description
    )


def test_account_block_public_acls_does_not_suppress_existing_acl_finding():
    resource = create_resource(
        account_evidence={
            "status": "configured",
            "configuration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        }
    )

    finding = check_broad_storage_acl_access(resource)

    assert isinstance(finding, Finding)
    assert finding.rule_id == "STORAGE004"
    assert finding.severity == "HIGH"

    assert (
        "Account-level BlockPublicAcls is enabled, but it does not "
        "neutralize existing ACL grants."
    ) in finding.description
