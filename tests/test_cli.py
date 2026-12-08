import json

from cloudguard.cli import main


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
    file_path.write_text(
        json.dumps(resources),
        encoding="utf-8",
    )

    exit_code = main(["scan", str(file_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Resources scanned: 1" in captured.out
    assert "Findings detected: 1" in captured.out
    assert "STORAGE001" in captured.out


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
    file_path.write_text(
        json.dumps(resources),
        encoding="utf-8",
    )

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

    # Verify the JSON report
    report = json.loads(json_path.read_text(encoding="utf-8"))

    assert report["resources_scanned"] == 1
    assert report["total_findings"] == 1
    assert report["total_risk_score"] == 10
    assert report["findings"][0]["risk_score"] == 10

    # Verify the HTML report
    html_report = html_path.read_text(encoding="utf-8")

    assert "CloudGuard Security Report" in html_report
    assert "Total Risk Score" in html_report
    assert "STORAGE001" in html_report
    assert "<p>10</p>" in html_report

    # Verify CLI confirmation messages
    assert "JSON report saved to:" in captured.out
    assert "HTML report saved to:" in captured.out
