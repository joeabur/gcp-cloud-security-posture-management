"""Compare a JSON audit report with the disposable lab's expected findings."""

import argparse
import json
import sys
from pathlib import Path
from string import Template
from typing import Any

DEFAULT_EXPECTED = (
    Path(__file__).resolve().parents[1] / "terraform" / "lab" / "expected_findings.json"
)


def compare_findings(
    report: dict[str, Any],
    expected: dict[str, Any],
    substitutions: dict[str, str],
) -> list[str]:
    results = report.get("results")
    if not isinstance(results, list):
        return ["Report must contain a results array."]

    by_check: dict[str, dict[str, Any]] = {}
    actual_ids: set[str] = set()
    errors: list[str] = []
    for result in results:
        if not isinstance(result, dict):
            return ["Every result must be an object."]
        check_id = result.get("check_id")
        status = result.get("status")
        findings = result.get("findings")
        if not isinstance(check_id, str) or not isinstance(status, str):
            return ["Each result must contain string check_id and status fields."]
        if status not in {"PASS", "FAIL", "ERROR", "NOT_ASSESSED"}:
            return [f"Result {check_id} has unknown status {status!r}."]
        if check_id in by_check:
            errors.append(f"Duplicate check result: {check_id}")
            continue
        if not isinstance(findings, list):
            return [f"Result {check_id} must contain a findings array."]
        by_check[check_id] = result
        if status in {"ERROR", "NOT_ASSESSED"}:
            detail = result.get("detail") or "no detail"
            errors.append(f"{check_id} is {status}: {detail}")
        for finding in findings:
            if not isinstance(finding, dict) or not isinstance(finding.get("id"), str):
                return [f"{check_id} contains a finding without a string id."]
            finding_id = finding["id"]
            if not finding_id.startswith(f"{check_id}:"):
                errors.append(
                    f"Finding {finding_id} does not belong to check {check_id}."
                )
            if finding_id in actual_ids:
                errors.append(f"Duplicate finding id: {finding_id}")
            actual_ids.add(finding_id)
        if status == "PASS" and findings:
            errors.append(f"{check_id} says PASS but includes findings.")
        if status == "FAIL" and not findings:
            errors.append(f"{check_id} says FAIL but contains no findings.")

    try:
        required_ids = _substitute_all(expected["required_findings"], substitutions)
        optional_ids = _substitute_all(expected["optional_findings"], substitutions)
        required_failures = _string_set(expected["required_failing_checks"])
        optional_checks = _string_set(expected["optional_checks"])
        clean_checks = _string_set(expected["clean_checks"])
    except (KeyError, TypeError, ValueError) as error:
        return [f"Invalid expected-findings configuration: {error}"]

    expected_ids = set(required_ids) | set(optional_ids)
    expected_check_ids = required_failures | optional_checks | clean_checks
    missing = set(required_ids) - actual_ids
    unexpected = actual_ids - expected_ids
    unexpected_checks = set(by_check) - expected_check_ids
    if missing:
        errors.append(f"Missing expected findings: {', '.join(sorted(missing))}")
    if unexpected:
        errors.append(f"Unexpected findings: {', '.join(sorted(unexpected))}")
    if unexpected_checks:
        errors.append(f"Unexpected checks: {', '.join(sorted(unexpected_checks))}")

    for check_id in required_failures:
        result = by_check.get(check_id)
        if result is None:
            errors.append(f"Required check is missing: {check_id}")
        elif result["status"] != "FAIL":
            errors.append(f"Expected {check_id} to FAIL, got {result['status']}.")
    for check_id in clean_checks:
        result = by_check.get(check_id)
        if result is None:
            errors.append(f"Expected-clean check is missing: {check_id}")
        elif result["status"] != "PASS":
            errors.append(f"Expected {check_id} to PASS, got {result['status']}.")
    for check_id in optional_checks:
        result = by_check.get(check_id)
        if result is None:
            errors.append(f"Optional check is missing: {check_id}")
        elif result["status"] not in {"PASS", "FAIL"}:
            errors.append(
                f"Optional check {check_id} must be PASS or FAIL, got "
                f"{result['status']}."
            )

    return errors


def _substitute_all(values: Any, substitutions: dict[str, str]) -> list[str]:
    if not isinstance(values, list) or not all(
        isinstance(value, str) for value in values
    ):
        raise TypeError("expected finding entries must be strings")
    return [Template(value).substitute(substitutions) for value in values]


def _string_set(values: Any) -> set[str]:
    if not isinstance(values, list) or not all(
        isinstance(value, str) for value in values
    ):
        raise TypeError("check ID entries must be strings")
    return set(values)


def _read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as file:
        data = json.load(file)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--expected", type=Path, default=DEFAULT_EXPECTED)
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--project-number", required=True)
    parser.add_argument("--bucket-name", required=True)
    args = parser.parse_args()

    try:
        errors = compare_findings(
            report=_read_json(args.report),
            expected=_read_json(args.expected),
            substitutions={
                "project_id": args.project_id,
                "project_number": args.project_number,
                "bucket_name": args.bucket_name,
            },
        )
    except (OSError, json.JSONDecodeError, ValueError, KeyError) as error:
        print(f"Could not compare reports: {error}", file=sys.stderr)
        return 2

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Audit findings match the expected disposable-lab results.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
