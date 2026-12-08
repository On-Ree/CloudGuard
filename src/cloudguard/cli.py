import argparse
import sys
from collections import Counter
from pathlib import Path

from cloudguard.html_reporter import generate_html_report
from cloudguard.loader import load_resources
from cloudguard.reporter import generate_json_report
from cloudguard.scanner import scan_resources


def _display_results(
    resources_count: int,
    findings,
) -> None:
    """Display the security scan results."""

    print("\n===================================")
    print("       CLOUDGUARD SECURITY SCAN")
    print("===================================")

    print(f"\nResources scanned: {resources_count}")
    print(f"Findings detected: {len(findings)}")

    if not findings:
        print("\nNo misconfigurations detected.")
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
        help="Scan cloud resources from a JSON file.",
    )

    scan_parser.add_argument(
        "file",
        type=Path,
        help="Path to the cloud resources JSON file.",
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

    if args.command == "scan":
        try:
            resources = load_resources(args.file)
            findings = scan_resources(resources)

            if args.output:
                json_path = generate_json_report(
                    findings=findings,
                    resources_scanned=len(resources),
                    output_path=args.output,
                )

            if args.html:
                html_path = generate_html_report(
                    findings=findings,
                    resources_scanned=len(resources),
                    output_path=args.html,
                )

        except (OSError, ValueError, TypeError) as exc:
            print(
                f"CloudGuard error: {exc}",
                file=sys.stderr,
            )
            return 2

        _display_results(len(resources), findings)

        if args.output:
            print(f"\nJSON report saved to: {json_path}")

        if args.html:
            print(f"\nHTML report saved to: {html_path}")

        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
