"""JSON and HTML renderers for check results."""

import html
import json
from collections.abc import Sequence
from typing import Any

from gcp_posture.models import CheckResult


def _result_dict(result: CheckResult) -> dict[str, Any]:
    return {
        "check_id": result.check_id,
        "status": result.status.value,
        "detail": result.detail,
        "findings": [
            {
                "id": finding.id,
                "severity": finding.severity.value,
                "resource": finding.resource,
                "evidence": finding.evidence,
                "remediation": {
                    "guidance": finding.remediation.guidance,
                    "gcloud_example": finding.remediation.gcloud_example,
                    "terraform_example": finding.remediation.terraform_example,
                },
            }
            for finding in result.findings
        ],
    }


def render_json(results: Sequence[CheckResult]) -> str:
    return json.dumps(
        {"results": [_result_dict(result) for result in results]},
        ensure_ascii=False,
        allow_nan=False,
        indent=2,
        sort_keys=True,
    )


def render_html(results: Sequence[CheckResult]) -> str:
    rows: list[str] = []
    for result in results:
        status = html.escape(result.status.value, quote=True)
        detail = html.escape(result.detail or "", quote=True)
        if result.findings:
            for finding in result.findings:
                evidence = json.dumps(
                    finding.evidence, ensure_ascii=False, sort_keys=True
                )
                remediation = finding.remediation
                rows.append(
                    "<tr>"
                    f"<td>{html.escape(result.check_id)}</td>"
                    f"<td>{status}</td>"
                    f"<td>{html.escape(finding.severity.value)}</td>"
                    f"<td>{html.escape(finding.resource)}</td>"
                    f"<td><code>{html.escape(evidence)}</code></td>"
                    "<td>"
                    f"{html.escape(remediation.guidance)}"
                    "<pre>"
                    f"gcloud: {html.escape(remediation.gcloud_example)}\n"
                    f"Terraform: {html.escape(remediation.terraform_example)}"
                    "</pre></td>"
                    "</tr>"
                )
        else:
            rows.append(
                "<tr>"
                f"<td>{html.escape(result.check_id)}</td>"
                f"<td>{status}</td>"
                "<td></td><td></td><td></td>"
                f"<td>{detail}</td>"
                "</tr>"
            )
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>GCP security posture report</title></head><body>"
        "<main><h1>GCP security posture report</h1>"
        "<table><thead><tr><th>Check</th><th>Status</th><th>Severity</th>"
        "<th>Resource</th><th>Evidence</th><th>Remediation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></main></body></html>"
    )
