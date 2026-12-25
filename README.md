# GCP Cloud Security Posture Management

A read-only Python toolkit for auditing a single Google Cloud project. The first
milestone implements three checks using a provider-neutral client contract and
synthetic recorded responses; it does not yet connect to Google Cloud.

## Architecture

```mermaid
flowchart LR
  Client[Read-only provider client] --> Registry[Check registry]
  Registry --> Storage[Storage checks]
  Registry --> Firewall[Firewall check]
  Registry --> Results[PASS / FAIL / ERROR / NOT_ASSESSED]
  Results --> JSON[JSON report]
  Results --> HTML[Escaped HTML report]
```

## Quick start

Python 3.12 is required. Install the locked development dependencies with
`uv sync --locked`, then run `uv run pytest`. The current checks use synthetic
recorded fixtures; no GCP credentials or project are required.

## Sample result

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
          "remediation": "Remove public IAM members from the bucket policy and grant access only to the required identities.",
          "resource": "synthetic-public-bucket",
          "severity": "high"
        }
      ],
      "status": "FAIL"
    }
  ]
}
```

## Limitations

- This milestone has no live GCP adapter or CLI and does not make cloud requests.
- Firewall results identify potentially public rules, not effective network
  reachability.
- An unknown effective public-access-prevention state or malformed firewall
  evidence is reported as `NOT_ASSESSED`, never as a pass.
- HTML report values are escaped; JSON preserves check status and evidence.

## Test coverage

Tests exercise pass and fail fixtures for all three checks, permission denial,
unknown or malformed evidence, and HTML escaping. Tests use synthetic fixtures
only; no real GCP environment has been tested.