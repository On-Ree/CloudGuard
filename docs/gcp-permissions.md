# GCP permissions

The Cloud Storage collector authenticates with Application Default Credentials.
Two separate controls decide what a request may do, and both must allow it:

- **OAuth scopes** limit what the access token can be used for.
- **IAM permissions** decide what the identity, such as a service account, may
  do.

The collector sends only `GET` requests to Cloud Storage. That describes the
collector's behaviour, not a limit on its token.

## IAM permissions

Grant these to the service account or user. A custom role containing only these
three permissions is preferable to a broad storage role.

| Permission | Needed for |
|---|---|
| `storage.buckets.list` | Listing buckets and their metadata |
| `storage.buckets.getIamPolicy` | Reading the IAM policy and both ACL lists |
| `storage.buckets.get` | Reading both ACL lists |

## OAuth scopes

**The requested scopes are not read-only.** The collector requests the Cloud
Storage SDK's default scopes:

- `https://www.googleapis.com/auth/devstorage.full_control`
- `https://www.googleapis.com/auth/devstorage.read_only`
- `https://www.googleapis.com/auth/devstorage.read_write`

| API call | Path under `/storage/v1/` | Accepted scopes |
|---|---|---|
| `buckets.list` | `b` | Read-only scopes are accepted |
| `buckets.getIamPolicy` | `b/{bucket}/iam` | `devstorage.full_control` or `cloud-platform` |
| `bucketAccessControls.list` | `b/{bucket}/acl` | `devstorage.full_control` or `cloud-platform` |
| `defaultObjectAccessControls.list` | `b/{bucket}/defaultObjectAcl` | `devstorage.full_control` or `cloud-platform` |

So `devstorage.full_control` is requested because the IAM and ACL reads do not
accept a read-only scope. A token with this scope is not restricted to reading:
keep the identity's IAM permissions to the three above.

The scopes actually on a token can differ from those requested:

- On Compute Engine, the instance's access scopes apply. The default access
  scopes include only `devstorage.read_only` for Cloud Storage, so IAM and ACL
  reads are denied until the instance has `cloud-platform` or
  `devstorage.full_control`.
- User credentials created with `gcloud auth application-default login` carry
  the scopes chosen at login.

## Behaviour when access is denied

A denied IAM or ACL read is recorded as `access_denied` on that bucket. A denied
bucket listing stops the scan.

Buckets with uniform bucket-level access have no ACLs, so the collector does not
request them.

The Cloud Storage API must be enabled for the project.

## References

- [IAM permissions for JSON methods](https://docs.cloud.google.com/storage/docs/access-control/iam-json)
- [Cloud Storage authentication and OAuth scopes](https://docs.cloud.google.com/storage/docs/authentication)
- [Compute Engine service accounts and access scopes](https://docs.cloud.google.com/compute/docs/access/service-accounts)
- [JSON API discovery document](https://storage.googleapis.com/$discovery/rest?version=v1), which lists the scopes per method

These requirements come from Google's published documentation and have not yet
been confirmed against a live project.
