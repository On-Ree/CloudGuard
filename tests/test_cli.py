import json
from unittest.mock import patch

import pytest

from cloudguard.cli import main
from cloudguard.models import CloudResource


def test_cli_scans_resources_and_displays_findings(
    tmp_path,
    capsys,
):
    resources = [
        {
            "id": "bucket-001",
            "provider": "aws",
            "resource_type": "storage_bucket",
            "name": "public-bucket",
            "region": "af-south-1",
            "properties": {
                "public_access": True,
                "encryption": True,
            },
            "tags": {
                "Environment": "test",
            },
        }
    ]

    file_path = tmp_path / "resources.json"
    file_path.write_text(json.dumps(resources), encoding="utf-8")

    exit_code = main(["scan", str(file_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Resources scanned: 1" in captured.out
    assert "Findings detected: 1" in captured.out
    assert "STORAGE001" in captured.out

    assert "ASSESSMENT COVERAGE" in captured.out
    assert "Total assessments: 4" in captured.out
    assert "PASS: 2" in captured.out
    assert "FAIL: 1" in captured.out
    assert "NOT ASSESSED: 1" in captured.out


def test_cli_reports_no_findings_for_empty_resources(
    tmp_path,
    capsys,
):
    file_path = tmp_path / "empty.json"
    file_path.write_text("[]", encoding="utf-8")

    exit_code = main(["scan", str(file_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Resources scanned: 0" in captured.out
    assert "No misconfigurations detected." in captured.out
    assert "Assessment coverage unavailable" in captured.out


def test_cli_warns_when_some_checks_are_not_assessed(
    tmp_path,
    capsys,
):
    resources = [
        {
            "id": "bucket-001",
            "provider": "aws",
            "resource_type": "storage_bucket",
            "name": "private-bucket",
            "region": "af-south-1",
            "properties": {
                "public_access": False,
                "encryption": True,
                "tag_collection_status": "available",
            },
            "tags": {
                "Environment": "test",
            },
        }
    ]

    file_path = tmp_path / "resources.json"
    file_path.write_text(json.dumps(resources), encoding="utf-8")

    exit_code = main(["scan", str(file_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Findings detected: 0" in captured.out
    assert "NOT ASSESSED: 1" in captured.out
    assert "Storage ACL details are unavailable." in captured.out
    assert "Some checks were not assessed." in captured.out


def test_cli_handles_missing_file(tmp_path, capsys):
    file_path = tmp_path / "missing.json"

    exit_code = main(["scan", str(file_path)])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "CloudGuard error:" in captured.err


def test_cli_handles_invalid_json(tmp_path, capsys):
    file_path = tmp_path / "invalid.json"
    file_path.write_text("{invalid}", encoding="utf-8")

    exit_code = main(["scan", str(file_path)])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Invalid JSON" in captured.err


def test_cli_generates_json_and_html_reports(
    tmp_path,
    capsys,
):
    resources = [
        {
            "id": "bucket-001",
            "provider": "aws",
            "resource_type": "storage_bucket",
            "name": "public-bucket",
            "region": "af-south-1",
            "properties": {
                "public_access": True,
                "encryption": True,
            },
            "tags": {
                "Environment": "test",
            },
        }
    ]

    file_path = tmp_path / "resources.json"
    file_path.write_text(json.dumps(resources), encoding="utf-8")

    json_path = tmp_path / "reports" / "report.json"
    html_path = tmp_path / "reports" / "report.html"

    exit_code = main(
        [
            "scan",
            str(file_path),
            "--output",
            str(json_path),
            "--html",
            str(html_path),
        ]
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert json_path.exists()
    assert html_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))

    assert report["resources_scanned"] == 1
    assert report["total_findings"] == 1
    assert report["total_risk_score"] == 10
    assert report["findings"][0]["risk_score"] == 10

    coverage = report["assessment_coverage"]

    assert coverage["available"] is True
    assert coverage["summary"] == {
        "total": 4,
        "PASS": 2,
        "FAIL": 1,
        "NOT_ASSESSED": 1,
    }

    assert len(coverage["assessments"]) == 4

    html_report = html_path.read_text(encoding="utf-8")

    assert "CloudGuard Security Report" in html_report
    assert "Total Risk Score" in html_report
    assert "Assessment Coverage" in html_report
    assert "STORAGE001" in html_report
    assert "NOT ASSESSED" in html_report
    assert "<p>10</p>" in html_report

    assert "JSON report saved to:" in captured.out
    assert "HTML report saved to:" in captured.out


def test_cli_scans_live_aws_resources(
    tmp_path,
    capsys,
):
    resources = [
        CloudResource(
            id="arn:aws:s3:::test-bucket",
            provider="aws",
            resource_type="storage_bucket",
            name="test-bucket",
            region="af-south-1",
            properties={
                "public_access": False,
                "encryption": {
                    "new_object_default": {
                        "status": "enabled",
                    },
                    "existing_objects": {
                        "status": "not_assessed",
                    },
                },
                "tag_collection_status": "available",
            },
            tags={
                "Environment": "production",
            },
        )
    ]

    json_path = tmp_path / "reports" / "aws-report.json"
    html_path = tmp_path / "reports" / "aws-report.html"

    with patch(
        "cloudguard.cli._collect_aws_resources",
        return_value=resources,
    ) as collector:
        exit_code = main(
            [
                "scan",
                "--provider",
                "aws",
                "--output",
                str(json_path),
                "--html",
                str(html_path),
            ]
        )

    captured = capsys.readouterr()

    collector.assert_called_once_with()

    assert exit_code == 0
    assert "Resources scanned: 1" in captured.out
    assert json_path.exists()
    assert html_path.exists()

    report = json.loads(json_path.read_text(encoding="utf-8"))

    assert report["assessment_coverage"]["available"] is True
    assert report["assessment_coverage"]["summary"]["total"] == 4


def test_cli_handles_aws_collection_failure(capsys):
    with patch(
        "cloudguard.cli._collect_aws_resources",
        side_effect=RuntimeError("Unable to locate AWS credentials."),
    ):
        exit_code = main(["scan", "--provider", "aws"])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "CloudGuard error:" in captured.err
    assert "Unable to locate AWS credentials." in captured.err


def test_cli_requires_a_resource_source():
    with pytest.raises(SystemExit) as exc_info:
        main(["scan"])

    assert exc_info.value.code == 2


def test_cli_rejects_multiple_resource_sources():
    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                "resources.json",
                "--provider",
                "aws",
            ]
        )

    assert exc_info.value.code == 2


def test_cli_handles_aws_client_error(capsys):
    from botocore.exceptions import ClientError

    with patch("cloudguard.collectors.aws.AWSCollector") as collector:
        collector.return_value.collect.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "Access denied",
                }
            },
            "ListBuckets",
        )

        exit_code = main(["scan", "--provider", "aws"])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "CloudGuard error:" in captured.err
    assert "AWS collection failed:" in captured.err
    assert "AccessDenied" in captured.err


def test_cli_handles_aws_connection_error(capsys):
    from botocore.exceptions import EndpointConnectionError

    with patch("cloudguard.collectors.aws.AWSCollector") as collector:
        collector.return_value.collect.side_effect = EndpointConnectionError(
            endpoint_url="https://s3.amazonaws.com"
        )

        exit_code = main(["scan", "--provider", "aws"])

    captured = capsys.readouterr()

    assert exit_code == 2
    assert "CloudGuard error:" in captured.err
    assert "AWS collection failed:" in captured.err
