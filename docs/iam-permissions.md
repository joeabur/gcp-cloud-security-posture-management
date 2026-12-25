# Proposed audit permissions

The check engine has a provider-neutral client interface; it currently makes
no GCP requests. Therefore it has no verified minimum permission set. Do not
grant these roles solely on the basis of this proposal.

Proposed least-privilege starting point for a future adapter:

| Scope | Proposed role | Intended read access |
| --- | --- | --- |
| Project | `roles/iam.securityReviewer` | Project IAM, service-account metadata, and key metadata |
| Project | `roles/storage.bucketViewer` | Bucket metadata and IAM policies |
| Project | `roles/compute.securityReviewer` | VPC firewall and network metadata |
| Optional SCC scope | `roles/securitycenter.findingsViewer` | Read SCC findings only |

Before implementing a GCP adapter, verify the roles' current permission
contents, API enablement requirements, inherited audit-policy behavior, and
resource-level scoping in Google's official documentation. Cloud documentation
was unreachable from the implementation environment, so these role mappings
and permissions are **NOT_ASSESSED**.

The audit is read-only. Do not grant Owner, Editor, Storage Admin, or a
Security Command Center administrator role to run it. Missing permission or
disabled API must produce `NOT_ASSESSED` or `ERROR`, never `PASS`.
