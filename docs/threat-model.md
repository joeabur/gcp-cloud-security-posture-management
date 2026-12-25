# Threat model

## Assets

- Project IAM bindings, service-account metadata, audit settings, bucket
  configuration, and firewall rules returned to a future read-only adapter.
- Findings and evidence in JSON or HTML reports. Resource names and policy
  details may be sensitive even when no secret is included.
- The Terraform lab's project, billing association, bucket, IAM grants, and
  firewall rules.

## Trust boundaries

- Cloud API responses and resource names are untrusted input.
- The report renderer is a browser boundary; all target-controlled HTML text is
  escaped.
- Terraform variables and local state are operator-controlled. Terraform state
  can contain sensitive project metadata and must not be committed.
- CI executes repository code with read-only repository permissions and no
  cloud credentials.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| API permission failures appear clean | Results use `ERROR` or `NOT_ASSESSED`; registry catches only explicit provider error types. |
| Malformed or incomplete evidence produces a pass | Invalid CIDRs, unknown settings, and unavailable effective audit policy are not assessed. |
| Audit log exceptions silently bypass coverage | Required log types with exempted members produce a failing finding. |
| Resource names inject HTML | JSON values and all HTML text, evidence, and remediation are escaped. |
| Report or Terraform state leaks environment detail | Reports are not uploaded by CI; state and `.tfvars` are ignored; no credentials are stored in fixtures. |
| Lab accidentally changes cloud resources | No autonomous apply occurs; the apply/destroy wrapper requires `--apply`; lab is empty and has no workloads. |
| Public grants or firewall rules expose resources | Lab README flags each public grant and firewall rule; no VM or object is provisioned. |

## Out of scope and known gaps

- Live API authentication, organization/folder inheritance resolution, and
  real-environment validation are not implemented.
- This project is not a penetration-testing tool and must only be used against
  projects the operator owns or is authorized to audit.
- An empty lab does not make public access safe; adding data or workloads would
  materially increase risk.
