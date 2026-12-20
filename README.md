# CloudGuard

**A multi-cloud security posture checker with live AWS and Azure storage assessment.**

CloudGuard is a Python-based cloud security posture checking project designed to identify common security misconfigurations in cloud environments.

It uses a rule-based detection engine to inspect cloud resource configurations, identify security weaknesses, calculate risk scores, assess evidence coverage, and generate security reports.

CloudGuard currently supports:

- JSON-based resource scanning.
- Live AWS S3 general purpose bucket collection.
- Live Azure Storage Account configuration collection.

AI-assisted contextual analysis is a planned enhancement. It is not part of the current implementation.

## Features

- Cloud resource configuration scanning.
- JSON-based resource loading and validation.
- Live AWS S3 general purpose bucket collection.
- Live Azure Storage Account collection.
- Paginated S3 bucket discovery.
- Account-level and bucket-level AWS Block Public Access assessment.
- Detection of public storage bucket policies.
- Detection of broad S3 bucket ACL permissions.
- Detection of explicitly disabled default storage encryption.
- Detection of missing environment tags.
- Detection of wildcard IAM permissions.
- Detection of unrestricted inbound network access.
- Detection of exposed SSH and RDP services.
- Detection of disabled audit logging.
- Detection of publicly accessible databases.
- Azure anonymous blob access assessment.
- Azure unrestricted storage network access assessment.
- Azure minimum TLS version assessment.
- Azure HTTPS-only transfer enforcement assessment.
- Handling of incomplete and unavailable configuration evidence.
- Security assessment coverage reporting.
- Severity-based risk scoring.
- JSON security reports.
- HTML security reports.
- Command-line interface.
- Automated test suite.

## Architecture

CloudGuard uses a modular architecture with a shared scanning and reporting pipeline.

- **Models:** Defines cloud resources, security findings, and assessment results.
- **Collectors:** Retrieves live cloud provider configurations.
- **AWS Collector:** Collects S3 bucket and account-level security configurations.
- **Azure Collector:** Collects Azure Storage Account configuration.
- **Loader:** Reads and validates JSON resource data.
- **Rules:** Contains provider-specific security detection rules.
- **Scanner:** Coordinates detection rules and assessment coverage.
- **Risk Engine:** Calculates risk scores from finding severity.
- **Reporters:** Generate JSON and HTML security reports.
- **CLI:** Provides the command-line interface.

The collectors normalize provider-specific configurations into the shared `CloudResource` model.

The scanner uses resource types to select the appropriate security rules. This keeps provider-specific checks separate while preserving a common reporting and assessment pipeline.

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
│       │   ├── aws.py
│       │   └── azure.py
│       ├── rules/
│       │   ├── storage.py
│       │   ├── database.py
│       │   ├── iam.py
│       │   ├── logging.py
│       │   ├── network.py
│       │   └── azure_storage.py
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

- Python 3.11 or later.
- pip.
- Windows, Linux, or macOS.
- Appropriate cloud credentials and permissions for live provider scanning.

CloudGuard uses optional dependency groups so users can install only the provider integrations they need.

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

For live Azure scanning and the complete test suite:

```bash
python -m pip install -e ".[dev,azure]"
```

For development and testing with both cloud providers:

```bash
python -m pip install -e ".[dev,aws,azure]"
```

The AWS extra installs Boto3.

The Azure extra installs the Azure Identity and Azure Management Storage SDK dependencies.

Cloud provider dependencies are optional. JSON-based scanning does not require AWS or Azure credentials.

## AWS Configuration

Live AWS scanning uses credentials available through the Boto3 credential provider chain.

Before running a live scan:

1. Configure a supported AWS credential provider.
2. Ensure the identity has the required read-only permissions.
3. Configure a suitable AWS Region.
4. Review the permissions and account scope.

CloudGuard does not require AWS credentials to be hardcoded into its source code.

See [AWS Permissions and Access Requirements](docs/aws-permissions.md) for the recommended IAM policy and permission explanations.

## Azure Configuration

Live Azure scanning uses Azure Identity authentication through `DefaultAzureCredential`.

Before running a live scan:

1. Configure a supported Azure authentication method.
2. Sign in or configure the appropriate identity.
3. Obtain the Azure subscription ID.
4. Ensure the identity has sufficient read permissions to list and inspect Storage Accounts.
5. Review the subscription scope before scanning.

CloudGuard requires an explicit subscription ID for Azure scanning.

The Azure collector uses the Azure Storage Management SDK to retrieve Storage Account configuration. It does not retrieve account keys, inspect stored blob contents, or modify cloud resources.

Azure authentication credentials should never be hardcoded into CloudGuard source files or committed to the repository.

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

Generate JSON and HTML reports:

```bash
cloudguard scan --provider aws --output reports/aws-report.json --html reports/aws-report.html
```

CloudGuard retrieves bucket configurations and account-level Block Public Access settings, normalizes the collected evidence, and passes the resources through the shared detection and reporting pipeline.

The AWS collector is read-only. It does not modify buckets, permissions, encryption settings, or stored objects.

### 3. Live Azure Scanning

Scan Storage Accounts in an explicitly selected Azure subscription:

```bash
cloudguard scan --provider azure --subscription-id YOUR_SUBSCRIPTION_ID
```

Generate JSON and HTML reports:

```bash
cloudguard scan --provider azure --subscription-id YOUR_SUBSCRIPTION_ID --output reports/azure-report.json --html reports/azure-report.html
```

Replace `YOUR_SUBSCRIPTION_ID` with the actual subscription ID.

The Azure collector retrieves Storage Account configuration and passes normalized resources through the shared scanning pipeline.

The current Azure storage assessment includes:

| Rule ID | Security check |
|---|---|
| AZSTORAGE001 | Anonymous blob access enabled |
| AZSTORAGE002 | Unrestricted public network access |
| AZSTORAGE003 | Minimum TLS version below TLS 1.2 |
| AZSTORAGE004 | HTTPS-only transfer disabled |

The checks are designed to distinguish between confirmed security weaknesses and unavailable or incomplete configuration evidence.

### 4. View Reports

Open the generated HTML report in a browser to review findings, risk information, and assessment coverage.

JSON reports can also be used for further analysis and integration with other tools.

## Assessment Coverage

CloudGuard tracks the assessment status of individual security checks.

Assessment results distinguish between:

- **PASS:** Available evidence indicates that the check passed.
- **FAIL:** Available evidence identifies a security weakness.
- **NOT_ASSESSED:** The check could not be evaluated because the necessary evidence was missing or unavailable.

A missing configuration value is not automatically treated as a secure configuration.

This approach helps prevent incomplete collection from being mistaken for successful security assessment.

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

Install the complete development and provider dependencies:

```bash
python -m pip install -e ".[dev,aws,azure]"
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

The test suite includes:

- Core scanning and reporting tests.
- AWS collector tests using mocked clients and Botocore Stubber.
- Azure collector tests using mocked clients.
- Azure-specific security rule tests.
- CLI integration tests.
- Assessment coverage tests.

The AWS and Azure collector tests do not require live cloud credentials or actual cloud accounts.

The project also includes a cross-platform GitHub Actions workflow that runs automated tests on Windows, Linux, and macOS using supported Python versions.

## Current Limitations

- AWS live collection currently supports general purpose S3 buckets.
- Azure live collection currently supports Storage Account configuration.
- Live Azure validation against a real subscription remains a separate validation milestone.
- Google Cloud live collection has not yet been implemented.
- Existing S3 object encryption is not assessed individually.
- Stored object contents are not retrieved or inspected.
- S3 access point policies and Object Ownership configurations are not independently assessed.
- Azure diagnostic settings and logging configurations are not yet assessed.
- Azure storage encryption is collected as configuration evidence but is not currently assessed through a dedicated encryption rule.
- A broad ACL finding does not independently prove effective public reachability.
- Detection relies on predefined security rules.
- Risk scoring relies on finding severity.
- AI-powered contextual analysis is not implemented.
- Automated cloud remediation is not implemented.

## Roadmap

1. Complete and validate live AWS scanning against a controlled AWS environment.
2. Expand AWS security assessment coverage.
3. Complete Azure integration and validate it against a controlled Azure environment.
4. Implement Google Cloud resource collection.
5. Develop contextual risk analysis and AI/ML-assisted capabilities.
6. Build a dashboard for reviewing cloud security findings.
7. Evaluate detection accuracy and improve the system.

## Project Status

CloudGuard is an actively developed cybersecurity engineering project.

Its current implementation includes:

- A shared cloud resource model.
- A modular provider-aware detection engine.
- AWS S3 live collection.
- Azure Storage Account live collection.
- AWS and Azure security assessment rules.
- Assessment coverage reporting.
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