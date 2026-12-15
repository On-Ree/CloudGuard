# CloudGuard

**A cloud security posture checker with live AWS S3 scanning.**

CloudGuard is a Python-based cloud security posture checking project designed to identify common security misconfigurations in cloud environments.

It uses a rule-based detection engine to inspect cloud resource configurations, identify security weaknesses, calculate risk scores, and generate security reports.

CloudGuard currently supports JSON-based resource scanning and live AWS S3 general purpose bucket collection. Its architecture is designed to support additional cloud providers in the future.

AI-assisted contextual analysis is a planned enhancement. It is not part of the current implementation.

## Features

- Cloud resource configuration scanning
- JSON-based resource loading and validation
- Live AWS S3 general purpose bucket collection
- Paginated S3 bucket discovery
- Account-level and bucket-level Block Public Access assessment
- Detection of public storage bucket policies
- Detection of broad S3 bucket ACL permissions
- Detection of explicitly disabled default storage encryption
- Detection of missing environment tags
- Detection of wildcard IAM permissions
- Detection of unrestricted inbound network access
- Detection of exposed SSH and RDP services
- Detection of disabled audit logging
- Detection of publicly accessible databases
- Handling of incomplete and unavailable AWS configuration evidence
- Severity-based risk scoring
- JSON security reports
- HTML security reports
- Command-line interface
- Automated test suite

## Architecture

CloudGuard uses a modular architecture with a shared scanning and reporting pipeline.

- **Models:** Defines cloud resources and security findings.
- **Collectors:** Retrieves live cloud provider configurations.
- **AWS Collector:** Collects S3 bucket and account-level security configurations.
- **Loader:** Reads and validates JSON resource data.
- **Rules:** Contains individual security detection rules.
- **Scanner:** Coordinates the detection rules.
- **Risk Engine:** Calculates risk scores from finding severity.
- **Reporters:** Generate JSON and HTML security reports.
- **CLI:** Provides the command-line interface.

The AWS collector normalizes its results into the shared `CloudResource` model, allowing the common rules engine to analyze both JSON resources and live AWS resources.

For more information, see [CloudGuard Architecture](docs/architecture.md).

## Project Structure

```text
CloudGuard/
├── .github/
│   └── workflows/
├── docs/
│   ├── architecture.md
│   └── aws-permissions.md
├── src/
│   └── cloudguard/
│       ├── collectors/
│       │   ├── base.py
│       │   └── aws.py
│       ├── rules/
│       ├── models.py
│       ├── loader.py
│       ├── scanner.py
│       ├── risk.py
│       ├── reporter.py
│       ├── html_reporter.py
│       └── cli.py
├── tests/
├── pyproject.toml
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.11 or later
- pip
- Windows, Linux, or macOS
- AWS credentials and appropriate IAM permissions for live AWS scanning

## Installation

Clone the repository:

```bash
git clone https://github.com/On-Ree/CloudGuard.git
cd CloudGuard
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On Linux or macOS:

```bash
source .venv/bin/activate
```

### Install dependencies

For JSON-based scanning and core development tools:

```bash
python -m pip install -e ".[dev]"
```

For live AWS scanning and the complete test suite:

```bash
python -m pip install -e ".[dev,aws]"
```

The AWS extra installs Boto3, which is required for live AWS collection and the AWS collector tests.

The AWS collector tests use mocked AWS clients and Botocore Stubber to simulate AWS API responses. They do not require live AWS credentials or access to an actual AWS account.

## AWS Configuration

Live AWS scanning uses the credentials available through the Boto3 credential provider chain.

Before running a live scan:

1. Configure a supported AWS credential provider.
2. Ensure the identity has the required read-only permissions.
3. Configure a suitable AWS Region.
4. Review the permissions and account scope.

CloudGuard does not require AWS credentials to be hardcoded into its source code.

See [AWS Permissions and Access Requirements](docs/aws-permissions.md) for the recommended IAM policy and detailed permission explanations.

## Usage

### 1. JSON-Based Scanning

Run a security scan:

```bash
cloudguard scan tests/fixtures/resources.json
```

Generate a JSON report:

```bash
cloudguard scan tests/fixtures/resources.json --output reports/scan-report.json
```

Generate an HTML report:

```bash
cloudguard scan tests/fixtures/resources.json --html reports/scan-report.html
```

Generate both reports:

```bash
cloudguard scan tests/fixtures/resources.json --output reports/scan-report.json --html reports/scan-report.html
```

### 2. Live AWS Scanning

Scan S3 buckets in the configured AWS account:

```bash
cloudguard scan --provider aws
```

Generate JSON and HTML reports from a live AWS scan:

```bash
cloudguard scan --provider aws --output reports/aws-report.json --html reports/aws-report.html
```

CloudGuard retrieves bucket configurations and account-level Block Public Access settings, normalizes the collected evidence, and passes the resources through the shared detection and reporting pipeline.

The live collector is read-only. It does not modify buckets, permissions, encryption settings, or stored objects.

### 3. View Reports

Open the generated HTML report in a browser to review findings and risk information.

JSON reports can also be used for further analysis and integration with other tools.

## Risk Scoring

CloudGuard currently uses an initial severity-based scoring model:

| Severity | Risk Score |
|---|---:|
| CRITICAL | 10 |
| HIGH | 7 |
| MEDIUM | 4 |
| LOW | 1 |

The total risk score is calculated by adding the scores of all findings.

These are project-defined initial weights, not an official industry scoring standard.

## Testing

Install the complete development and AWS dependencies before running the full test suite:

```bash
python -m pip install -e ".[dev,aws]"
```

Run the automated test suite:

```bash
pytest -q
```

Check code quality:

```bash
ruff check .
```

Check formatting:

```bash
ruff format --check .
```

The AWS tests include both mock-based unit tests and Botocore Stubber tests. Neither requires live AWS credentials.

The project also includes a cross-platform GitHub Actions workflow that runs automated tests on Windows, Linux, and macOS using supported Python versions.

## Current Limitations

- Live provider collection currently supports AWS general purpose S3 buckets only.
- Azure and Google Cloud live collectors have not yet been implemented.
- Existing S3 object encryption is not assessed individually.
- Stored object contents are not retrieved or inspected.
- S3 access point policies and Object Ownership configurations are not independently assessed.
- A broad ACL finding does not independently prove effective public reachability.
- Detection currently relies on predefined rules.
- Risk scoring currently relies on finding severity.
- AI-powered contextual analysis is not implemented.
- Automated cloud remediation is not implemented.

## Roadmap

Planned development stages:

1. Complete and validate live AWS scanning against a controlled AWS environment.
2. Expand AWS security assessment coverage.
3. Implement Azure resource collection.
4. Implement Google Cloud resource collection.
5. Develop contextual risk analysis and AI/ML-assisted capabilities.
6. Build a dashboard for reviewing cloud security findings.
7. Evaluate detection accuracy and improve the system.

## Project Status

CloudGuard is an actively developed cybersecurity engineering project.

Its current implementation includes:

- A shared cloud resource model.
- A modular rule-based detection engine.
- AWS S3 live collection.
- Bucket-level and account-level security configuration assessment.
- Risk scoring.
- CLI-based scanning.
- JSON and HTML reporting.
- Automated tests and cross-platform CI.

The project prioritizes engineering quality, accurate security evidence, testing, documentation, and maintainable architecture.

## Documentation

- [Architecture](docs/architecture.md)
- [AWS Permissions and Access Requirements](docs/aws-permissions.md)

## Author

Developed as an individual cybersecurity project.
