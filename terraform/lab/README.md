# Disposable GCP posture lab

This Terraform configuration creates a new project and deliberately
misconfigured, empty resources for testing the report comparator. It has not
been applied or tested against a real organization.

## Public-access warnings

- The bucket grants `allUsers` object viewer access and leaves public access
  prevention inherited. If an organization policy does not enforce prevention,
  any object later added to the bucket may be publicly readable.
- A project-level `allUsers` Viewer grant exposes project metadata.
- Two firewall rules allow public SSH/RDP and all protocols. They have no VM or
  subnet targets in this lab, but can expose any workload later attached to the
  network.
- The synthetic service account receives Editor.
- User-managed keys are intentionally not created: Terraform state can contain
  private-key material. Key checks are exercised with synthetic fixtures.

Do not weaken organization policies to make the lab apply. Public access
controls may reject the intentionally unsafe grants; in that case stop and
record the result instead of bypassing the control.

## Cost and data warnings

No VM, object, log sink, or running workload is provisioned. A billing account
is required to create and associate the project. An empty bucket and firewall
rules are configured, but this does not guarantee zero charges in every
environment; check current Google Cloud pricing and your billing policies
before applying. Adding data or workloads changes the risk and cost profile.

The lab creates a project with Terraform's `deletion_policy = "DELETE"`. A
destroy removes the project and its resources. The bucket uses
`force_destroy = false`, so destroy should fail rather than erase objects if
any have been added.

## Prepare and inspect

1. Copy `terraform.tfvars.example` to `terraform.tfvars` and replace the
   organization ID, billing account ID, project ID, and globally unique bucket
   name. The real IDs belong only in this ignored local file.
2. From the repository root, initialize and inspect the plan:

   ```sh
   ./scripts/lab.sh init -lockfile=readonly
   ./scripts/lab.sh plan -var-file=terraform.tfvars
   ```

3. Review every resource, public grant, cost implication, and the target
   organization. The agent has not applied this configuration.
4. Only after separate human approval, use the explicit apply guard:

   ```sh
   ./scripts/lab.sh apply --apply -var-file=terraform.tfvars
   ```

## Compare findings

After a future live adapter writes the standard JSON report, compare it with
the fixture's expected results:

```sh
uv run --locked python scripts/compare_findings.py \
  --report report.json \
  --project-id "$(terraform -chdir=terraform/lab output -raw project_id)" \
  --project-number "$(terraform -chdir=terraform/lab output -raw project_number)" \
  --bucket-name "$(terraform -chdir=terraform/lab output -raw bucket_name)"
```

The comparator requires the known intentionally failing checks, permits
environment-dependent public-access-prevention, default-compute-account, and
inherited audit findings, and requires the service-account key checks to pass.
Any `ERROR`, `NOT_ASSESSED`, unexpected check, or unexpected finding fails the
comparison.

## Destroy

Confirm the exact project ID, ensure the bucket is empty, and ensure no resource
was added outside Terraform. Then explicitly approve the deletion:

```sh
./scripts/lab.sh destroy --apply -var-file=terraform.tfvars
```

The wrapper passes the explicit flag through as operator confirmation; it does
not make destruction safe or reversible. Never use this lab with production
data or a shared project.
