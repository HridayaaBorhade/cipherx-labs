import json
import unittest

from cipherx.analyzer import AnalysisError, analyze


class URLAnalysisTests(unittest.TestCase):
    def test_detects_multiple_static_url_indicators(self):
        result = analyze("url", "http://192.0.2.10/account/verify")
        self.assertEqual(result["severity"], "Moderate")
        self.assertGreaterEqual(len(result["indicators"]), 3)
        self.assertEqual(result["type"], "url")

    def test_accepts_domain_without_scheme(self):
        result = analyze("url", "docs.example.com")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["severity"], "Low")

    def test_rejects_invalid_url(self):
        with self.assertRaises(AnalysisError):
            analyze("url", "javascript:alert(1)")


class EmailAnalysisTests(unittest.TestCase):
    def test_detects_pressure_credentials_and_links(self):
        result = analyze("email", "Urgent: verify your account immediately at https://example.invalid/login")
        self.assertEqual(result["severity"], "High")
        self.assertEqual(len(result["indicators"]), 3)

    def test_rejects_empty_text(self):
        with self.assertRaises(AnalysisError):
            analyze("email", "  ")


class VulnerabilityAnalysisTests(unittest.TestCase):
    def test_scores_findings_and_caps_total(self):
        report = json.dumps([
            {"id": "CVE-A", "package": "alpha", "cvss": 9.8, "fixed_version": "3.2"},
            {"id": "CVE-B", "package": "beta", "severity": "high"},
        ])
        result = analyze("vulnerability", report)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["severity"], "High")
        self.assertIn("upgrade to 3.2", result["indicators"][0]["detail"])

    def test_rejects_invalid_json_and_out_of_range_cvss(self):
        with self.assertRaises(AnalysisError):
            analyze("vulnerability", "{")
        with self.assertRaises(AnalysisError):
            analyze("vulnerability", '[{"cvss":11}]')

    def test_empty_report_is_low_risk(self):
        result = analyze("vulnerability", "[]")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["indicators"], [])


if __name__ == "__main__":
    unittest.main()
