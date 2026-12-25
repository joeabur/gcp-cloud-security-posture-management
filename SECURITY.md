# Security policy

## Reporting a vulnerability

Do not include credentials, private project identifiers, or customer data in a
public issue. Use GitHub's private vulnerability reporting or security
advisory feature for this repository if available. If it is unavailable, open a
minimal issue asking maintainers for a private reporting channel.

## Scope

This project is currently a mock-tested check engine and Terraform lab
definition. It has no live GCP API adapter. Do not treat a passing fixture or
local test as evidence that a real project is secure.

Never commit service-account keys, Terraform state, real `.tfvars`, access
tokens, or reports containing sensitive resource information.
