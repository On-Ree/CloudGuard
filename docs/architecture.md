# CloudGuard Architecture

## 1. Overview

CloudGuard is a Python-based cloud security posture checker designed to identify common security misconfigurations in cloud environments.

The current version uses a rule-based detection engine to analyze sample cloud resource configurations provided in JSON format.

## 2. System Architecture

CloudGuard follows a modular architecture. Each component is responsible for a specific task.

### Main Components

- **Models:** Defines cloud resources and security findings.
- **Loader:** Reads and validates cloud resource data from JSON files.
- **Rules Engine:** Contains individual security checks for identifying misconfigurations.
- **Scanner:** Coordinates the execution of detection rules.
- **Risk Engine:** Calculates risk scores based on finding severity.
- **Reporters:** Generate JSON and HTML security reports.
- **CLI:** Allows users to run scans through the command line.

## 3. Scanning Workflow

1. The user provides a JSON file containing cloud resource configurations.
2. The loader reads and validates the resource data.
3. The scanner receives the loaded resources.
4. The detection rules inspect each resource.
5. Security findings are generated when misconfigurations are detected.
6. The risk engine calculates risk scores.
7. The reporters generate JSON and HTML reports.
8. The user reviews the results.

## 4. Detection Categories

CloudGuard currently checks for:

- Publicly accessible storage.
- Disabled storage encryption.
- Missing environment tags.
- Wildcard IAM permissions.
- Unrestricted inbound network access.
- Exposed SSH and RDP services.
- Disabled audit logging.
- Publicly accessible databases.

## 5. Risk Scoring

CloudGuard uses an initial severity-based scoring model:

| Severity | Score |
|---|---:|
| CRITICAL | 10 |
| HIGH | 7 |
| MEDIUM | 4 |
| LOW | 1 |

The total risk score is calculated by adding the scores of all findings.

These values are project-defined weights and are not an official industry scoring standard.

## 6. Current Limitations

- Resource configurations are currently supplied through JSON files.
- Live cloud provider integration is not yet implemented.
- Detection currently relies on predefined rules.
- AI-powered contextual analysis is planned for a future development stage.
- Automated remediation is not currently supported.

## 7. Future Improvements

Planned improvements include:

1. Live cloud provider integration.
2. AI/ML-assisted security analysis.
3. Context-aware risk prioritization.
4. A dashboard for reviewing security findings.
5. Expanded detection rules and evaluation.

## 8. Technology Stack

- Python
- JSON
- Pytest
- Ruff
- HTML
- Git and GitHub (for version control and project hosting)