# CloudGuard Architecture

## 1. Overview

CloudGuard is a Python-based cloud security posture checker designed to identify common security misconfigurations in cloud environments.

The current implementation supports two scanning approaches:

- JSON-based scanning using supplied cloud resource configurations.
- Live AWS scanning of Amazon S3 general purpose buckets.

CloudGuard uses a shared, rule-based detection engine to analyze normalized cloud resources, identify security weaknesses, calculate risk scores, and generate security reports.

The architecture is designed to support additional cloud providers in the future. Azure and Google Cloud integration are planned but are not currently implemented.

AI-assisted analysis is also a future enhancement. The current detection engine is rule-based.

## 2. System Architecture

CloudGuard follows a modular architecture. Each component is responsible for a specific task.

### Main Components

- **Models:** Defines the common cloud resource and security finding data structures.
- **Collectors:** Retrieves live cloud resource configurations and normalizes them into the common resource model.
- **AWS Collector:** Collects Amazon S3 bucket configurations and account-level S3 security settings.
- **Loader:** Reads and validates cloud resource data from JSON files.
- **Rules Engine:** Contains individual security checks for identifying misconfigurations.
- **Scanner:** Coordinates the execution of detection rules against collected resources.
- **Risk Engine:** Calculates risk scores based on finding severity.
- **Reporters:** Generate JSON and HTML security reports.
- **CLI:** Allows users to run JSON-based or live AWS scans through the command line.

### Provider Integration

CloudGuard separates provider-specific collection from shared security analysis.

The current AWS integration uses:

- **Amazon S3:** Bucket discovery and bucket-level configuration collection.
- **AWS STS:** Retrieves the AWS account ID associated with the active credentials.
- **Amazon S3 Control:** Retrieves account-level Block Public Access settings.

The AWS collector converts collected information into the shared `CloudResource` model.

This allows the existing scanner, detection rules, risk engine, and reporting components to process AWS resources without requiring a separate scanning pipeline.

Future Azure and Google Cloud collectors will follow the same general design.

## 3. Scanning Workflow

CloudGuard supports two scanning workflows.

### 3.1 JSON-Based Scanning

1. The user provides a JSON file containing cloud resource configurations.
2. The loader reads and validates the resource data.
3. The scanner receives the loaded resources.
4. The detection rules inspect each resource.
5. Security findings are generated when misconfigurations are detected.
6. The risk engine calculates risk scores.
7. The reporters generate JSON and HTML reports.
8. The user reviews the results.

### 3.2 Live AWS Scanning

1. The user selects AWS as the scanning provider through the CLI.
2. The AWS collector initializes the required AWS SDK clients using the configured AWS credential provider chain.
3. Amazon S3 `ListBuckets` is used with pagination to discover general purpose buckets.
4. AWS STS retrieves the account ID.
5. Amazon S3 Control retrieves the account-level Block Public Access configuration once per scan containing discovered buckets.
6. The collector retrieves the available configuration evidence for each bucket, including:
   - Bucket ACL grants.
   - Bucket policy public-access status.
   - Bucket-level Block Public Access settings.
   - Default encryption configuration.
   - Bucket tags.
   - Bucket region.
7. The collector normalizes the collected information into `CloudResource` objects.
8. Account-level and bucket-level security evidence is made available to the shared detection rules.
9. The scanner evaluates the resources.
10. The risk engine and report generators process the findings.
11. The user reviews the scan results and generated reports.

### 3.3 Handling Incomplete Evidence

CloudGuard distinguishes between a configuration being disabled and information being unavailable.

Examples include:

- `available`: The requested configuration was successfully collected.
- `unavailable`: The AWS API request could not provide the required information, for example because of insufficient permissions or a connection failure.
- `not_configured`: AWS explicitly reports that a particular optional configuration is absent.
- `unrecognized`: The API response is incomplete or cannot be interpreted reliably.
- `not_assessed`: The collector does not inspect that particular area.

These distinctions help prevent incomplete collection from being incorrectly interpreted as a secure configuration.

## 4. Common Resource Model

CloudGuard uses a shared `CloudResource` data structure:

```python
@dataclass
class CloudResource:
    id: str
    provider: str
    resource_type: str
    name: str
    region: str
    properties: dict[str, Any]
    tags: dict[str, str]
```

Provider-specific configuration evidence is stored in the `properties` dictionary.

For the AWS S3 collector, relevant properties include:

- `public_access`: Bucket policy public-access status.
- `public_acl`: Whether broad ACL grants were identified.
- `public_acl_details`: Details of broad ACL grants.
- `block_public_access`: Bucket-level Block Public Access configuration.
- `account_block_public_access`: Account-level Block Public Access configuration and collection status.
- `encryption`: Evidence about default encryption for new object uploads and the assessment status of existing objects.
- `tag_collection_status`: Indicates whether bucket tags were successfully collected.
- `region_collection_status`: Indicates whether the bucket region was identified.

Account-level Block Public Access settings are collected once per scan and associated with the discovered bucket resources.

## 5. Detection Categories

CloudGuard currently includes detection rules for:

| Rule ID | Detection |
|---|---|
| STORAGE001 | Publicly accessible storage policies |
| STORAGE002 | Explicitly disabled default storage encryption |
| STORAGE003 | Missing Environment tags |
| STORAGE004 | Broad S3 bucket ACL permissions |
| IAM001 | Wildcard IAM actions |
| IAM002 | Broad IAM service permissions |
| NET001 | Public network exposure |
| NET002 | Exposed SSH and RDP management services |
| LOG001 | Disabled or missing audit logging |
| DB001 | Publicly accessible databases |

The storage detection rules consider both bucket-level and account-level Block Public Access evidence when evaluating broad ACL grants.

An enabled `IgnorePublicAcls` setting at either level suppresses the corresponding existing ACL exposure finding.

`BlockPublicAcls` is treated differently: it prevents certain new public ACL operations but does not neutralize existing ACL grants.

A broad ACL finding identifies configured permissions. It does not independently establish that the resource is publicly reachable.

## 6. Risk Scoring

CloudGuard uses an initial severity-based scoring model:

| Severity | Score |
|---|---:|
| CRITICAL | 10 |
| HIGH | 7 |
| MEDIUM | 4 |
| LOW | 1 |

The total risk score is calculated by adding the scores of all findings.

These values are project-defined weights and are not an official industry scoring standard.

## 7. Current Limitations

- Live cloud collection currently supports AWS general purpose S3 buckets only.
- Azure and Google Cloud live collectors have not yet been implemented.
- S3 directory buckets are not covered by the current bucket discovery implementation.
- Existing S3 object encryption is not assessed individually. The collector inspects default encryption for new uploads.
- The collector does not retrieve or analyze stored object contents.
- S3 access point policies and S3 Object Ownership configurations are not independently collected.
- A broad ACL finding does not by itself prove effective public reachability.
- Detection currently relies on predefined rules.
- AI-powered contextual analysis is not currently implemented.
- Automated remediation is not supported.

## 8. Future Improvements

Planned improvements include:

1. Complete and validate live AWS scanning against a controlled AWS environment.
2. Expand AWS security coverage and improve effective-access assessment.
3. Implement Azure resource collection.
4. Implement Google Cloud resource collection.
5. Introduce contextual risk prioritization and AI/ML-assisted analysis.
6. Develop a dashboard for reviewing security findings.
7. Expand detection rules and evaluate detection accuracy.

## 9. Technology Stack

- Python
- Boto3
- JSON
- Pytest
- Ruff
- HTML
- Git and GitHub
- AWS S3
- AWS STS
- Amazon S3 Control

## 10. Related Documentation

- [AWS Permissions and Access Requirements](aws-permissions.md)
- [Project README](../README.md)
