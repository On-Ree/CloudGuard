import argparse
import sys
from collections import Counter
from pathlib import Path

from cloudguard.html_reporter import generate_html_report
from cloudguard.loader import load_resources
from cloudguard.models import AssessmentStatus, ScanResult
from cloudguard.reporter import generate_json_report
from cloudguard.scanner import scan_resources_detailed


def _collect_aws_resources():
    """Collect live AWS resources using the AWS collector."""

    try:
        from botocore.exceptions import BotoCoreError, ClientError

        from cloudguard.collectors.aws import AWSCollector

    except ImportError as exc:
        raise RuntimeError(
            "AWS scanning requires the optional dependencies. "
            'Install them with: pip install -e ".[aws]"'
        ) from exc

    try:
        collector = AWSCollector()
        return collector.collect()

    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"AWS collection failed: {exc}") from exc


def _collect_azure_resources(subscription_id: str):
    """Collect live Azure storage accounts using the Azure collector."""

    try:
        from azure.core.exceptions import AzureError

        from cloudguard.collectors.azure import AzureCollector

    except ImportError as exc:
        raise RuntimeError(
            "Azure scanning requires the optional dependencies. "
            'Install them with: pip install -e ".[azure]"'
        ) from exc

    try:
        collector = AzureCollector(subscription_id=subscription_id)
        return collector.collect()

    except ImportError as exc:
        raise RuntimeError(
            "Azure scanning requires the optional dependencies. "
            'Install them with: pip install -e ".[azure]"'
        ) from exc

    except AzureError as exc:
        raise RuntimeError(f"Azure collection failed: {exc}") from exc


def _collect_gcp_resources(project_id: str, organization_id: str | None = None):
    """Collect live GCP Cloud Storage resources for one project."""

    try:
        from google.api_core import exceptions as google_api_exceptions
        from google.auth import exceptions as google_auth_exceptions
        from requests.exceptions import RequestException

        from cloudguard.collectors.gcp import GCPCollector

    except ImportError as exc:
        raise RuntimeError(
            "GCP scanning requires the optional dependencies. "
            'Install them with: pip install -e ".[gcp]"'
        ) from exc

    try:
        collector_args = {"project_id": project_id}

        if organization_id is not None:
            collector_args["organization_id"] = organization_id

        collector = GCPCollector(**collector_args)
        return collector.collect()

    except (
        google_auth_exceptions.TransportError,
        google_auth_exceptions.TimeoutError,
        RequestException,
    ) as exc:
        raise RuntimeError(f"GCP connection failed: {exc}") from exc

    except (
        google_auth_exceptions.GoogleAuthError,
        google_api_exceptions.Unauthorized,
    ) as exc:
        raise RuntimeError(
            "GCP authentication failed. Configure Application Default "
            "Credentials before running a live GCP scan."
        ) from exc

    except google_api_exceptions.Forbidden as exc:
        raise RuntimeError(
            f"GCP permission denied: {exc}. "
            "Verify that the configured identity has the required "
            "permissions for the requested project and Cloud Storage resources."
        ) from exc

    except google_api_exceptions.GoogleAPIError as exc:
        raise RuntimeError(f"GCP collection failed: {exc}") from exc

    except ImportError as exc:
        raise RuntimeError(
            "GCP scanning requires the optional dependencies. "
            'Install them with: pip install -e ".[gcp]"'
        ) from exc

    except (RuntimeError, ValueError) as exc:
        raise RuntimeError(f"GCP collection failed: {exc}") from exc


def _display_results(
    resources_count: int,
    scan_result: ScanResult,
) -> None:
    """Display findings and assessment coverage."""

    findings = scan_result.findings
    assessments = scan_result.assessments

    print("\n===================================")
    print("       CLOUDGUARD SECURITY SCAN")
    print("===================================")

    print(f"\nResources scanned: {resources_count}")
    print(f"Findings detected: {len(findings)}")

    print("\nASSESSMENT COVERAGE")
    print("-----------------------------------")

    assessment_counts = Counter(assessment.status.value for assessment in assessments)

    pass_count = assessment_counts.get(AssessmentStatus.PASS.value, 0)
    fail_count = assessment_counts.get(AssessmentStatus.FAIL.value, 0)
    not_assessed_count = assessment_counts.get(
        AssessmentStatus.NOT_ASSESSED.value,
        0,
    )

    print(f"Total assessments: {len(assessments)}")
    print(f"PASS: {pass_count}")
    print(f"FAIL: {fail_count}")
    print(f"NOT ASSESSED: {not_assessed_count}")

    if not assessments:
        print(
            "\nAssessment coverage unavailable: no assessment records were generated."
        )

    elif not_assessed_count:
        print("\nWARNING: Some security checks could not be completed.")

        print("\nINCOMPLETE ASSESSMENTS")
        print("-----------------------------------")

        for assessment in assessments:
            if assessment.status == AssessmentStatus.NOT_ASSESSED:
                print(f"\nRule ID: {assessment.rule_id}")
                print(f"Resource ID: {assessment.resource_id}")
                print(f"Reason: {assessment.reason or 'No reason provided.'}")

    else:
        print("\nAll generated assessments had sufficient evidence.")

    if not findings:
        print("")

        if not assessments:
            print("No misconfigurations detected. Assessment coverage is unavailable.")

        elif not_assessed_count:
            print(
                "No misconfigurations detected among completed checks. "
                "Some checks were not assessed."
            )

        else:
            print("No misconfigurations detected in completed assessments.")

    else:
        print("\nSECURITY FINDINGS")
        print("-----------------------------------")

        for finding in findings:
            print(f"\nRule ID: {finding.rule_id}")
            print(f"Resource ID: {finding.resource_id}")
            print(f"Title: {finding.title}")
            print(f"Severity: {finding.severity}")
            print(f"Description: {finding.description}")
            print(f"Recommendation: {finding.recommendation}")

        severity_counts = Counter(finding.severity for finding in findings)

        print("\nSEVERITY SUMMARY")
        print("-----------------------------------")

        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            count = severity_counts.get(severity, 0)

            if count:
                print(f"{severity}: {count}")

    print("\n===================================")
    print("          SCAN COMPLETE")
    print("===================================")


def main(argv: list[str] | None = None) -> int:
    """Run the CloudGuard command-line application."""

    parser = argparse.ArgumentParser(
        prog="cloudguard",
        description="CloudGuard cloud security misconfiguration scanner.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan cloud resources from JSON or a cloud provider.",
    )

    scan_parser.add_argument(
        "file",
        nargs="?",
        type=Path,
        help="Path to a cloud resources JSON file.",
    )

    scan_parser.add_argument(
        "--provider",
        choices=("aws", "azure", "gcp"),
        help="Cloud provider for live scanning.",
    )

    scan_parser.add_argument(
        "--subscription-id",
        help="Azure subscription ID. Required when using --provider azure.",
    )

    scan_parser.add_argument(
        "--project-id",
        help="GCP project ID. Required when using --provider gcp.",
    )

    scan_parser.add_argument(
        "--organization-id",
        help=(
            "Numeric GCP organization ID for inherited IAM analysis. "
            "Without it, IAM analysis is project-scoped."
        ),
    )

    scan_parser.add_argument(
        "--output",
        type=Path,
        help="Save the scan results as a JSON report.",
    )

    scan_parser.add_argument(
        "--html",
        type=Path,
        help="Save the scan results as an HTML report.",
    )

    args = parser.parse_args(argv)

    if args.file is None and args.provider is None:
        scan_parser.error("provide a JSON file or specify --provider.")

    if args.file is not None and args.provider is not None:
        scan_parser.error("choose either a JSON file or --provider, not both.")

    if args.provider == "azure" and not args.subscription_id:
        scan_parser.error("--subscription-id is required when using --provider azure.")

    if args.provider != "azure" and args.subscription_id is not None:
        scan_parser.error("--subscription-id can only be used with --provider azure.")

    if args.provider == "gcp" and not args.project_id:
        scan_parser.error("--project-id is required when using --provider gcp.")

    if args.provider != "gcp" and args.project_id is not None:
        scan_parser.error("--project-id can only be used with --provider gcp.")

    if args.provider != "gcp" and args.organization_id is not None:
        scan_parser.error("--organization-id can only be used with --provider gcp.")

    try:
        if args.provider == "aws":
            resources = _collect_aws_resources()

        elif args.provider == "azure":
            resources = _collect_azure_resources(args.subscription_id)

        elif args.provider == "gcp":
            if args.organization_id is None:
                resources = _collect_gcp_resources(args.project_id)
            else:
                resources = _collect_gcp_resources(
                    args.project_id,
                    organization_id=args.organization_id,
                )

        else:
            resources = load_resources(args.file)

        scan_result = scan_resources_detailed(resources)

        if args.output:
            json_path = generate_json_report(
                findings=scan_result.findings,
                resources_scanned=len(resources),
                output_path=args.output,
                assessments=scan_result.assessments,
            )

        if args.html:
            html_path = generate_html_report(
                findings=scan_result.findings,
                resources_scanned=len(resources),
                output_path=args.html,
                assessments=scan_result.assessments,
            )

    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(
            f"CloudGuard error: {exc}",
            file=sys.stderr,
        )
        return 2

    _display_results(len(resources), scan_result)

    if args.output:
        print(f"\nJSON report saved to: {json_path}")

    if args.html:
        print(f"\nHTML report saved to: {html_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
