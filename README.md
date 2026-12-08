
# CloudGuard

**An AI-powered cloud security misconfiguration detection project.**

CloudGuard is a Python-based cloud security posture checker designed to identify common security misconfigurations in cloud environments.

It currently uses a rule-based detection engine to inspect cloud resource configurations, identify security weaknesses, calculate risk scores, and generate security reports.

The current prototype uses JSON-based sample cloud resources. Live cloud provider integration and AI-powered analysis are planned future enhancements.

## Features

- Cloud resource configuration scanning
- Detection of public storage access
- Detection of disabled storage encryption
- Detection of missing environment tags
- Detection of wildcard IAM permissions
- Detection of unrestricted inbound network access
- Detection of exposed SSH and RDP services
- Detection of disabled audit logging
- Detection of publicly accessible databases
- Severity-based risk scoring
- JSON security reports
- HTML security reports
- Command-line interface
- Automated test suite

## Architecture

CloudGuard is organized into separate components:

- **Models:** Defines cloud resources and security findings.
- **Loader:** Reads and validates JSON resource data.
- **Rules:** Contains individual security detection rules.
- **Scanner:** Coordinates the detection rules.
- **Risk Engine:** Calculates risk scores from finding severity.
- **Reporters:** Generate JSON and HTML security reports.
- **CLI:** Provides the command-line interface.

## Project Structure

```text
cloud-posture-checker/
├── src/
│   └── cloudguard/
│       ├── rules/
│       ├── models.py
│       ├── loader.py
│       ├── scanner.py
│       ├── risk.py
│       ├── reporter.py
│       ├── html_reporter.py
│       └── cli.py
├── tests/
├── docs/
├── reports/
├── pyproject.toml
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.11 or later
- pip
- Windows, Linux, or macOS

## Installation

Clone the repository:

```bash
git clone https://github.com/On-Ree/CloudGuard.git
cd cloud-posture-checker
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows Command Prompt:

```cmd
.venv\Scripts\activate.bat
```

Install the project and development dependencies:

```bash
python -m pip install -e ".[dev]"
```

## Usage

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

Open the HTML report in your browser to review the findings.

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

## Current Limitations

- Uses sample JSON cloud resources rather than live cloud provider collection.
- Detection is currently rule-based.
- Risk scoring currently relies on finding severity.
- No automated cloud remediation is implemented.

## Roadmap

Planned development stages:

1. Complete and stabilize the core detection engine.
2. Introduce live cloud resource collection.
3. Develop contextual risk analysis and AI/ML capabilities.
4. Build a dashboard for reviewing cloud security findings.
5. Evaluate detection accuracy and improve the system.

## Project Status

CloudGuard is an actively developed cybersecurity project. Its current prototype includes a working detection engine, risk scoring, CLI, JSON and HTML reporting, and automated tests.

## Author

Developed as an individual cybersecurity project.
