# GCP permissions

CloudGuard's GCP collector uses Application Default Credentials (ADC). The
same credentials are used by the Cloud Storage JSON API, the Organization
Policy API, Cloud Asset Policy Analyzer, and Cloud Resource Manager.

Two controls affect API access:

- **OAuth scopes** limit which Google APIs an access token can call.
- **IAM permissions** determine which resources and operations the identity can
  access.

The collector sends read-only `GET` requests. That describes its behaviour,
not the authority granted by its OAuth scopes. In particular, the Storage SDK's
`devstorage.full_control` scope and the `cloud-platform` scope are not
read-only. Keep the identity's IAM permissions narrowly scoped.

## Cloud Storage IAM permissions

Grant the following permissions on the project or bucket as appropriate. A
custom role is preferable to a broad storage role when practical.

| Permission | Needed for |
|---|---|
| `storage.buckets.list` | Discovering buckets in the selected project |
| `storage.buckets.getIamPolicy` | Reading each bucket's IAM policy |
| `storage.buckets.get` | Reading bucket ACL and default-object ACL lists |
| `storage.objects.list` | Listing object metadata and all object generations |
| `storage.objects.getIamPolicy` | Returning object ACLs in the full object-list projection |

Both `storage.buckets.get` and `storage.buckets.getIamPolicy` are required
for the bucket ACL and default-object ACL list methods. The object inventory
uses `objects.list` with `projection=full`,
`versions=true`, and a page size of up to 1,000. CloudGuard follows every
`nextPageToken`. A later page failure leaves the object ACL assessment
incomplete; it does not turn the assessment into a pass. CloudGuard does not
read object contents.

When Uniform Bucket-Level Access is enabled, bucket and object ACLs are not
used for access control. The collector skips the ACL-list calls for that
bucket.

## Cloud Asset Policy Analyzer permissions

CloudGuard makes one synchronous Policy Analyzer query for each bucket. It
uses the organization as the query scope when `--organization-id` is supplied.
Before querying, CloudGuard uses Cloud Resource Manager to verify that the
project is a descendant of the supplied organization. It follows the project's
parent folders and will not run the organization query when the project cannot
be verified. A failed or mismatched hierarchy check leaves IAM coverage
`NOT_ASSESSED` rather than allowing an unrelated organization's empty result
to be treated as a clean assessment.

The identity needs the following Cloud Asset permissions on the selected
organization scope:

| Permission | Needed for |
|---|---|
| `cloudasset.assets.analyzeIamPolicy` | Running the IAM analysis |
| `cloudasset.assets.searchAllResources` | Resolving resources in the analysis |
| `cloudasset.assets.searchAllIamPolicies` | Searching allow policies in the analysis |

The identity also needs `serviceusage.services.use` on the project used to
send the query. `iam.roles.get` is needed on custom IAM roles when custom roles
are encountered. The effective Public Access Prevention read also requires
`orgpolicy.policies.get` on the selected project.

Organization hierarchy verification also requires:

| Permission | Needed for |
|---|---|
| `resourcemanager.projects.get` | Reading the selected project's parent |
| `resourcemanager.folders.get` | Following folder parents to the organization |

The predefined `roles/browser` or `roles/resourcemanager.viewer` role includes
these hierarchy-read permissions. Grant the role where it can be inherited by
the project and its parent folders. A custom role with only the two permissions
can be used instead, with access granted on the project and each parent folder
that CloudGuard must inspect.

Google's predefined `roles/cloudasset.viewer` role provides the common Cloud
Asset Inventory permissions when granted on the selected scope.
`roles/serviceusage.serviceUsageConsumer` provides
`serviceusage.services.use` when granted on the query's consumer project. If
custom IAM roles are in use, `roles/iam.roleViewer` provides the additional
role-inspection permission. Custom roles containing only the required
permissions can also be used.

Enable the **Cloud Asset API**, **Cloud Resource Manager API**, and
**Organization Policy API** in the project used to send the API requests. This
may be the same project being scanned, but it does not have to be. Enable the
**Cloud Storage API** in the project being scanned. The identity must also have
`orgpolicy.policies.get` permission to read the effective Public Access
Prevention policy for the selected project.

## Organization scope and assessment coverage

Run an organization-wide analysis by supplying the numeric organization ID:

```powershell
cloudguard scan --provider gcp --project-id YOUR_PROJECT_ID --organization-id YOUR_ORGANIZATION_NUMBER
```

Without `--organization-id`, CloudGuard queries only the project scope. That
cannot rule out public IAM grants inherited from folders or the organization.
A clean project-scoped result is therefore reported as `NOT_ASSESSED` for the
IAM rule when effective Public Access Prevention is not enforced. Confirmed
public grants can still produce findings. When an organization ID is supplied,
CloudGuard verifies the project's ancestor chain using the Resource Manager
API; if the ID is wrong or the hierarchy cannot be read, it does not run the
organization query and leaves IAM coverage `NOT_ASSESSED`.

Cloud Asset Policy Analyzer analyses IAM **allow** policies. It does not
account for IAM deny policies, and Cloud Asset Inventory IAM policy data can
be delayed by approximately 36 hours. A newly added or removed allow binding
might therefore not appear immediately in an analysis result. A clean result
is an assessment of the available Cloud Asset Inventory view, not a real-time
proof that no public access exists. For urgent verification after an IAM policy
change, verify the affected resource's current IAM policy through its source
service API as well; do not treat Policy Analyzer as a real-time enforcement
check.

A finding identifies a public allow grant; it is not a complete simulation of
all effective access controls. Conditional grants that cannot be evaluated
reliably, incomplete responses, permission errors, and quota errors do not
produce a clean pass. A public principal in the direct bucket policy is not
itself sufficient to prove object access: CloudGuard requires Policy Analyzer
to identify at least one relevant `storage.objects.*` permission before it
reports an object-access finding. If a direct public binding exists but its
object permissions cannot be confirmed, the assessment remains
`NOT_ASSESSED` rather than producing a potentially misleading finding or pass.

The synchronous analysis query has a maximum resource expansion of 1,000
resources when expansion is requested. CloudGuard does not enable descendant
resource expansion for its bucket-level query. It analyses the selected
bucket's applicable IAM allow policies and separately enumerates object ACLs
through the Cloud Storage API.

Without an organization-level Security Command Center Premium or Enterprise
activation, the Policy Analyzer quota is 20 queries per organization per day.
Because CloudGuard performs one query per bucket, a scan can exhaust this
quota. A quota-exhausted bucket receives `NOT_ASSESSED`; rerun the scan after
the quota becomes available or use an appropriately activated organization.

## OAuth scopes

CloudGuard requests the Storage SDK's default scopes and adds the
`cloud-platform` scope for Cloud Asset Policy Analyzer:

- `https://www.googleapis.com/auth/devstorage.full_control`
- `https://www.googleapis.com/auth/devstorage.read_only`
- `https://www.googleapis.com/auth/devstorage.read_write`
- `https://www.googleapis.com/auth/cloud-platform`

| API call | Accepted/requested scope context |
|---|---|
| Cloud Storage bucket listing | Storage SDK scopes; read-only access is sufficient for the list operation |
| Bucket IAM policy and ACL reads | `devstorage.full_control` or `cloud-platform` |
| Object listing with ACL projection | `devstorage.full_control` or `cloud-platform` |
| Organization Policy effective-policy read | `cloud-platform` |
| Cloud Asset `analyzeIamPolicy` | `cloud-platform` |

The scopes actually available to ADC can differ from the scopes requested by
the application:

- On Compute Engine, the VM's configured access scopes also apply. A VM with
  only the default Cloud Storage read-only scope cannot perform the IAM/ACL
  reads that require `devstorage.full_control` or `cloud-platform`, and it
  cannot call Policy Analyzer without `cloud-platform`.
- User credentials created with `gcloud auth application-default login` carry
the scopes granted during login. Re-authorize ADC with the required scopes if
  the existing token does not include them.

## Behaviour when access is denied or evidence is incomplete

- A denied bucket listing stops the scan because CloudGuard cannot know which
  buckets were omitted.
- A denied or failed per-bucket read is recorded against that bucket, and
  collection continues for other buckets.
- Policy Analyzer quota exhaustion is recorded as `quota_exceeded`.
- A partially read object listing retains public ACL entries already confirmed
  on completed pages, but the ACL rule remains incomplete unless a confirmed
  finding is present.
- Confirmed public grants remain findings even when another evidence source is
  incomplete.
- Buckets with Uniform Bucket-Level Access enabled do not require ACL
  enumeration.

## References

- [Cloud Storage IAM permissions for JSON API methods](https://docs.cloud.google.com/storage/docs/access-control/iam-json)
- [Cloud Storage IAM roles and permissions](https://docs.cloud.google.com/iam/docs/roles-permissions/storage)
- [Cloud Storage objects.list JSON API reference](https://docs.cloud.google.com/storage/docs/json_api/v1/objects/list)
- [Cloud Storage authentication and OAuth scopes](https://docs.cloud.google.com/storage/docs/authentication)
- [Compute Engine service accounts and access scopes](https://docs.cloud.google.com/compute/docs/access/service-accounts)
- [Cloud Asset Inventory analyzeIamPolicy REST reference](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/analyzeIamPolicy)
- [Cloud Asset Inventory roles and permissions](https://docs.cloud.google.com/asset-inventory/docs/roles-permissions)
- [Policy Analyzer: analyze allow policies](https://docs.cloud.google.com/policy-intelligence/docs/analyze-iam-policies)
- [Cloud Asset Inventory resource names](https://docs.cloud.google.com/asset-inventory/docs/asset-names)
- [Cloud Asset Inventory asset types and policy data freshness](https://docs.cloud.google.com/asset-inventory/docs/asset-types)
- [Cloud Resource Manager projects.get](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/get)
- [Cloud Resource Manager folders.get](https://docs.cloud.google.com/resource-manager/reference/rest/v3/folders/get)
- [Cloud Resource Manager roles and permissions](https://docs.cloud.google.com/iam/docs/roles-permissions/resourcemanager)

These requirements are based on Google's published documentation. They have
not yet been confirmed against a live GCP project.
