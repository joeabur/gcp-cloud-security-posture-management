"""Tests for report status preservation and HTML escaping."""

import json
import unittest

from gcp_posture.models import (
    CheckResult,
    CheckStatus,
    Finding,
    Remediation,
    Severity,
)
from gcp_posture.reports import render_html, render_json


class ReportTests(unittest.TestCase):
    def test_json_keeps_non_pass_status_and_detail(self) -> None:
        results = (
            CheckResult(
                check_id="gcs.permission",
                status=CheckStatus.NOT_ASSESSED,
                detail="Required permission was denied.",
            ),
        )

        report = json.loads(render_json(results))

        self.assertEqual(report["results"][0]["status"], "NOT_ASSESSED")
        self.assertEqual(
            report["results"][0]["detail"],
            "Required permission was denied.",
        )

    def test_html_escapes_resource_evidence_and_remediation(self) -> None:
        results = (
            CheckResult(
                check_id="test.escape",
                status=CheckStatus.FAIL,
                findings=(
                    Finding(
                        id="finding-1",
                        severity=Severity.HIGH,
                        resource="<script>alert(1)</script>",
                        evidence={"member": "<img src=x onerror=alert(1)>"},
                        remediation=Remediation(
                            guidance="Remove <script> access.",
                            gcloud_example="gcloud command <script>",
                            terraform_example='value = "<script>"',
                        ),
                    ),
                ),
            ),
        )

        report = render_html(results)

        self.assertNotIn("<script>", report)
        self.assertNotIn("<img", report)
        self.assertIn("&lt;script&gt;", report)
        self.assertIn("&lt;img", report)
