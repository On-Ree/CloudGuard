from unittest.mock import patch

import pytest

from cloudguard.cli import main
from cloudguard.models import CloudResource


def test_cli_scans_live_azure_resources(
    tmp_path,
    capsys,
):
    resources = [
        CloudResource(
            id="/subscriptions/test-sub/resourceGroups/test-rg/"
            "providers/Microsoft.Storage/storageAccounts/teststorage",
            provider="azure",
            resource_type="azure_storage_account",
            name="teststorage",
            region="eastus",
            properties={
                "allow_blob_public_access": False,
                "public_network_access": "Disabled",
                "network_default_action": None,
                "network_rule_set_status": "not_required",
                "minimum_tls_version": "TLS1_2",
                "minimum_tls_version_status": "available",
                "supports_https_traffic_only": True,
            },
            tags={
                "Environment": "test",
            },
        )
    ]

    json_path = tmp_path / "reports" / "azure-report.json"
    html_path = tmp_path / "reports" / "azure-report.html"

    with patch(
        "cloudguard.cli._collect_azure_resources",
        return_value=resources,
    ) as collector:
        exit_code = main(
            [
                "scan",
                "--provider",
                "azure",
                "--subscription-id",
                "test-subscription-id",
                "--output",
                str(json_path),
                "--html",
                str(html_path),
            ]
        )

    captured = capsys.readouterr()

    collector.assert_called_once_with("test-subscription-id")

    assert exit_code == 0
    assert "Resources scanned: 1" in captured.out
    assert json_path.exists()
    assert html_path.exists()


def test_cli_requires_azure_subscription_id():
    with pytest.raises(SystemExit) as exc_info:
        main(["scan", "--provider", "azure"])

    assert exc_info.value.code == 2


def test_cli_rejects_subscription_id_for_aws():
    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                "--provider",
                "aws",
                "--subscription-id",
                "test-subscription-id",
            ]
        )

    assert exc_info.value.code == 2


def test_cli_rejects_subscription_id_with_json_file(tmp_path):
    file_path = tmp_path / "resources.json"
    file_path.write_text("[]", encoding="utf-8")

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                str(file_path),
                "--subscription-id",
                "test-subscription-id",
            ]
        )

    assert exc_info.value.code == 2


def test_cli_handles_azure_collection_failure(capsys):
    with patch(
        "cloudguard.cli._collect_azure_resources",
        side_effect=RuntimeError("Azure authentication failed."),
    ):
        exit_code = main(
            [
                "scan",
                "--provider",
                "azure",
                "--subscription-id",
                "test-subscription-id",
            ]
        )

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "CloudGuard error:" in captured.err
    assert "Azure authentication failed." in captured.err
