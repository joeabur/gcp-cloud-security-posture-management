This is a public security engineering portfolio project. It must be something a real team could adopt.

Working rules
- Make small changes. Finish the current milestone only, then stop and summarise.
- Python 3.12, type hints, pytest, ruff, mypy. Lock dependencies.
- Every security check ships with a failing fixture, a passing fixture and a test.
- Never report a check as passed if it errored or lacked permission. Report ERROR or NOT_ASSESSED.
- Run the tests and show the real output. Never claim something works without running it.
- Do not invent APIs, CLI flags or config keys. Check current official documentation; if unsure, say so.

Security
- No secrets, real account IDs or employer data. Use synthetic data and .env.example.
- Least privilege. Read-only by default. Any change to an environment needs an explicit --apply flag.
- Pin GitHub Actions to commit SHAs and container images to digests.
- Test only systems I own or local lab targets.

Every repo needs
- README: problem, architecture diagram (Mermaid), quick start, sample output, limitations.
- Threat model, Dockerfile, CI workflow, LICENSE, SECURITY.md.
- State clearly what was tested against mocks and what against a real environment.