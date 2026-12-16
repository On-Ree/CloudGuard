# CloudGuard AWS Permissions and Access Requirements

## 1. Purpose

This document describes the AWS permissions required by CloudGuard's current live AWS collector.

The collector currently supports Amazon S3 general purpose bucket discovery and configuration assessment.

Its purpose is to inspect security configurations without modifying AWS resources or accessing stored object contents.

CloudGuard uses Boto3 and the AWS SDK credential provider chain to authenticate requests. AWS credentials must be configured outside the CloudGuard source code.

## 2. AWS Services Used

The current collector uses three AWS services:

| Service | Purpose |
|---|---|
| Amazon S3 | Discovers buckets and collects bucket-level security configurations. |
| AWS Security Token Service (STS) | Identifies the AWS account associated with the active credentials. |
| Amazon S3 Control | Retrieves effective account-level Block Public Access settings. |

Account-level Block Public Access settings may include controls inherited from AWS Organizations policies.

The collector retrieves these settings once per scan containing discovered buckets.

## 3. API-to-IAM Permission Mapping

The following table maps the collector's AWS API calls to their IAM permissions.

| AWS API operation | IAM permission | Resource scope |
|---|---|---|
| S3 `ListBuckets` | `s3:ListAllMyBuckets` | `*` |
| S3 `GetBucketAcl` | `s3:GetBucketAcl` | Bucket ARN |
| S3 `GetBucketPolicyStatus` | `s3:GetBucketPolicyStatus` | Bucket ARN |
| S3 `GetPublicAccessBlock` | `s3:GetBucketPublicAccessBlock` | Bucket ARN |
| S3 `GetBucketEncryption` | `s3:GetEncryptionConfiguration` | Bucket ARN |
| S3 `GetBucketTagging` | `s3:GetBucketTagging` | Bucket ARN |
| S3 Control `GetPublicAccessBlock` | `s3:GetAccountPublicAccessBlock` | `*` |
| STS `GetCallerIdentity` | No additional IAM permission required | Not applicable |

The account-level action is named `s3:GetAccountPublicAccessBlock`, even though the SDK operation is called through the S3 Control client.

AWS documents that `GetCallerIdentity` does not require an IAM permission.

## 4. Recommended Read-Only IAM Policy

The following policy provides the permissions required by the current collector.

Replace the bucket resource scope with specific bucket ARNs when a narrower assessment scope is required.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListGeneralPurposeBuckets",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ReadBucketSecurityConfigurations",
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketAcl",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketTagging"
      ],
      "Resource": "arn:aws:s3:::*"
    },
    {
      "Sid": "ReadAccountBlockPublicAccess",
      "Effect": "Allow",
      "Action": [
        "s3:GetAccountPublicAccessBlock"
      ],
      "Resource": "*"
    }
  ]
}
```

### Resource scope explanation

**Account inventory**

`s3:ListAllMyBuckets` requires `"Resource": "*"` because this action does not support a bucket resource ARN.

**Bucket configuration**

The bucket-level read operations use:

```text
arn:aws:s3:::*
```

This allows the configured identity to inspect bucket configurations across the buckets it is otherwise authorized to access.

The wildcard can be replaced with individual bucket ARNs when the assessment is restricted to a known set of buckets.

**Account-level configuration**

`s3:GetAccountPublicAccessBlock` also uses `"Resource": "*"`, because the action does not support a resource-level ARN in the Amazon S3 Service Authorization Reference.

## 5. Conditional Region Discovery

CloudGuard prefers the `BucketRegion` value returned by paginated `ListBuckets` responses.

The collector uses `HeadBucket` only when that region value is missing or unavailable.

A successful `HeadBucket` request normally requires:

```text
s3:ListBucket
```

However, AWS documents that the response contains the bucket-location header even when the requester does not have permission to access the bucket.

CloudGuard handles the resulting access-denied response and attempts to extract:

```text
x-amz-bucket-region
```

For this reason, `s3:ListBucket` is not included in the baseline policy.

This also avoids granting bucket object-listing access solely for region discovery.

If a future implementation requires successful `HeadBucket` requests, the permission can be considered separately and restricted to the relevant bucket ARNs. Note that `s3:ListBucket` also authorizes bucket object listing.

## 6. Permissions Deliberately Excluded

The current collector does not require permissions to modify AWS resources.

The baseline policy deliberately excludes:

| Permission category | Reason |
|---|---|
| `s3:Put*` | CloudGuard does not modify S3 configurations. |
| `s3:Delete*` | CloudGuard does not delete S3 resources or configurations. |
| `s3:GetObject` | CloudGuard does not retrieve stored object contents. |
| `s3:PutObject` | CloudGuard does not upload objects. |
| `s3:DeleteObject` | CloudGuard does not delete objects. |
| KMS decryption permissions | CloudGuard does not decrypt existing S3 objects. |
| IAM administrative permissions | CloudGuard does not create or modify IAM identities or policies. |

The STS `GetCallerIdentity` operation does not require an additional IAM permission.

## 7. Account-Level Block Public Access Assessment

CloudGuard retrieves the effective account-level Block Public Access configuration through S3 Control.

The collector records the following settings:

- `BlockPublicAcls`
- `IgnorePublicAcls`
- `BlockPublicPolicy`
- `RestrictPublicBuckets`

The response is associated with each discovered S3 bucket resource.

The collector distinguishes between:

| Status | Meaning |
|---|---|
| `configured` | All four settings were successfully recognized. |
| `not_configured` | AWS reported that no account-level configuration exists. |
| `unavailable` | The collector could not retrieve the configuration, for example because access was denied or a connection failed. |
| `unrecognized` | The response was incomplete or could not be interpreted reliably. |

When AWS returns `NoSuchPublicAccessBlockConfiguration`, the collector records the configuration as not configured.

When access is denied, it records the settings as unavailable rather than treating them as disabled or enabled.

A partially recognized response can preserve individual Boolean settings while identifying the overall configuration as incomplete.

## 8. How CloudGuard Uses the Settings

Amazon S3 evaluates Block Public Access using both bucket-level and effective account-level settings. Account-level settings automatically inherit organization-level policies when applicable.

CloudGuard's current `STORAGE004` rule uses the following logic:

- Bucket-level `IgnorePublicAcls = True`: Suppresses the broad ACL finding.
- Account-level `IgnorePublicAcls = True`: Suppresses the broad ACL finding.
- Both settings false: The broad ACL finding remains.
- Either required setting unavailable or unrecognized: The finding remains, and the description identifies the uncertainty.

`BlockPublicAcls` is assessed separately.

It prevents certain new public ACL operations but does not neutralize existing ACL grants. Therefore, it does not independently suppress `STORAGE004`.

The rule identifies configured broad ACL permissions. It does not independently establish that the bucket is publicly reachable.

Other factors, such as S3 Object Ownership and access point configurations, can also affect effective access.

## 9. Operational Requirements

Before running a live AWS scan:

1. Configure AWS credentials through a supported Boto3 credential provider.
2. Make sure the configured identity has the required read permissions.
3. Configure a suitable AWS Region for the SDK clients.
4. Keep credentials out of source files, reports, and Git commits.
5. Review the IAM permissions and account scope before granting access.

CloudGuard uses the credentials already available to its AWS SDK session. It does not require credentials to be hardcoded into the application.

## 10. Current Assessment Scope

The current collector assesses:

- General purpose S3 bucket discovery.
- Bucket ACL configuration.
- Bucket policy public-access status.
- Bucket-level Block Public Access.
- Effective account-level Block Public Access.
- Default encryption configuration for new uploads.
- Bucket tags.
- Bucket region.

The current collector does not:

- Inspect stored object contents.
- Assess encryption on every existing object.
- Inspect S3 access point policies.
- Independently assess S3 Object Ownership configurations.
- Perform automated remediation.
- Provide a complete evaluation of every possible public-access path.

S3 directory buckets are outside the current discovery scope because the implemented `ListBuckets` workflow does not support them.

## 11. AWS Documentation References

The following official AWS documentation supports the API mappings and permission requirements used by CloudGuard:

1. [Amazon S3 Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html)
2. [Amazon S3 ListBuckets API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html)
3. [Amazon S3 GetBucketAcl API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketAcl.html)
4. [Amazon S3 GetBucketPolicyStatus API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html)
5. [Amazon S3 GetBucketPublicAccessBlock API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html)
6. [Amazon S3 GetBucketEncryption API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketEncryption.html)
7. [Amazon S3 GetBucketTagging API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketTagging.html)
8. [Amazon S3 Control GetPublicAccessBlock API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_control_GetPublicAccessBlock.html)
9. [AWS STS GetCallerIdentity API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
10. [Blocking Public Access to Amazon S3 Storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
11. [Amazon S3 HeadBucket API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html)
