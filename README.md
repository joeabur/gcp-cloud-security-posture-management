# GCP Cloud Security Posture Management

A read-only audit engine and disposable Terraform lab for a single Google Cloud
project. The audit checks and reports are implemented, but this milestone does
not yet include a live GCP API adapter or project-scanning CLI.

## Architecture

```mermaid
flowchart LR
  Adapter[Provider-neutral read-only client] --> Registry[Check registry]
  Registry --> Storage[Storage checks]
  Registry --> Network[Firewall checks]
  Registry --> IAM[IAM and service-account checks]
  Registry --> Logs[Audit-log checks]
  Storage --> Results[PASS / FAIL / ERROR / NOT_ASSESSED]
  Network --> Results
  IAM --> Results
  Logs --> Results
  Results --> JSON[JSON report]
  Results --> HTML[Escaped HTML report]
  Lab[Disposable Terraform lab] --> Compare[Expected-findings comparator]
  JSON --> Compare
```

## Implemented checks

The 12 checks cover public bucket IAM, public access prevention, uniform bucket
access, public SSH/RDP and all-port ingress, basic project roles, public project
principals, default Compute Engine service-account Editor, active and old
user-managed service-account keys, and Admin Read/Data Access audit logging
including configured identity exemptions.
Each check reports its own status; errors and insufficient permissions never
become passes.

## Quick start

Python 3.12 is required. Install the locked development dependencies with
`uv sync --locked`, then run `uv run pytest`. Tests use recorded synthetic
responses; they require no GCP credentials or project. The current checks use a
provider-neutral interface, not real GCP API responses.

The pinned test container can be run with `docker build -t gcp-posture-tests .`
and `docker run --rm gcp-posture-tests`.

## Sample output

This is output from the JSON renderer using the public-bucket failing fixture:

```json
{
  "results": [
    {
      "check_id": "gcs.public_bucket_iam",
      "detail": null,
      "findings": [
        {
          "evidence": {
            "members": "allUsers",
            "roles": "roles/storage.objectViewer"
          },
          "id": "gcs.public_bucket_iam:synthetic-public-bucket",
          "remediation": {
            "gcloud_example": "gcloud storage buckets remove-iam-policy-binding gs://BUCKET_NAME --member=allUsers --role=roles/storage.objectViewer",
            "guidance": "Remove public IAM members from the bucket policy and grant access only to required identities.",
            "terraform_example": "Remove the allUsers google_storage_bucket_iam_member resource."
          },
          "resource": "synthetic-public-bucket",
          "severity": "high"
        }
      ],
      "status": "FAIL"
    }
  ]
}
```

## Disposable lab

The lab is under `terraform/lab`. It provisions a disposable project, an empty
bucket, IAM grants, a network and public firewall rules. It provisions no VMs,
objects, user-managed service-account keys, log sinks, or workloads. See
[`terraform/lab/README.md`](terraform/lab/README.md) for warnings, expected
findings, and destroy instructions. Never run the apply or destroy wrapper
without its explicit `--apply` flag and your own approval.

## Limitations and test scope

- No live GCP API adapter or CLI is implemented; nothing in this repo has
  scanned a real GCP project.
- Fixtures are synthetic normalized responses, not captured provider responses.
- Firewall checks detect broad configured rules, but do not evaluate firewall
  priorities, deny-rule precedence, or effective reachability.
- Audit checks need effective policy data; inaccessible inherited policy is
  `NOT_ASSESSED`. Configured exemptions for required audit types fail the check.
- The proposed IAM role set is not verified against current Google Cloud IAM
  documentation. Review `docs/iam-permissions.md` before granting roles.
- The gcloud remediation examples were not verified against current Google
  Cloud CLI documentation and have not been run; review their syntax before use.
- No Terraform lab was applied. The examples have not been validated against a
  real organization or billing account.

The test suite covers pass/fail fixtures for all checks, permission denial,
provider errors, malformed or unknown evidence, HTML escaping, and expected
lab findings. No real GCP environment was tested.
