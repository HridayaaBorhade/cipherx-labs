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

    def test_accepts_domain_with_port_without_scheme(self):
        result = analyze("url", "localhost:8080/health")
        self.assertEqual(result["score"], 0)

    def test_rejects_invalid_url(self):
        with self.assertRaises(AnalysisError):
            analyze("url", "javascript:alert(1)")

    def test_detects_punycode_and_numeric_looking_hosts(self):
        punycode = analyze("url", "https://xn--e1afmkfd.example/")
        numeric = analyze("url", "http://127.1/login")
        self.assertIn(
            "Internationalized hostname",
            [item["title"] for item in punycode["indicators"]],
        )
        self.assertIn(
            "Numeric-looking hostname",
            [item["title"] for item in numeric["indicators"]],
        )

    def test_rejects_malformed_authority_and_ambiguous_schemes(self):
        invalid_urls = (
            "https://bad_host.example/",
            "https://example.com:invalid/",
            "ftp://example.com",
            "https://example.com\\@evil.test",
        )
        for value in invalid_urls:
            with self.subTest(value=value), self.assertRaises(AnalysisError):
                analyze("url", value)

    def test_accepts_ipv6_and_idn_hostnames(self):
        ipv6 = analyze("url", "https://[2001:db8::1]/")
        idn = analyze("url", "https://пример.рф/")
        self.assertIn(
            "IP address host",
            [item["title"] for item in ipv6["indicators"]],
        )
        self.assertIn(
            "Internationalized hostname",
            [item["title"] for item in idn["indicators"]],
        )

    def test_rejects_non_text_and_overlong_values(self):
        with self.assertRaises(AnalysisError):
            analyze("url", None)
        with self.assertRaises(AnalysisError):
            analyze("url", "a" * 2049)


class EmailAnalysisTests(unittest.TestCase):
    def test_detects_pressure_credentials_and_links(self):
        result = analyze(
            "email",
            "Urgent: verify your account immediately at https://example.invalid/login",
        )
        self.assertEqual(result["severity"], "High")
        self.assertEqual(len(result["indicators"]), 3)

    def test_rejects_empty_text(self):
        with self.assertRaises(AnalysisError):
            analyze("email", "  ")

    def test_detects_shortener_even_with_sentence_punctuation(self):
        result = analyze("email", "Visit https://bit.ly/abc.")
        self.assertIn(
            "Shortened link",
            [item["title"] for item in result["indicators"]],
        )

    def test_rejects_overlong_message(self):
        with self.assertRaises(AnalysisError):
            analyze("email", "x" * 20_001)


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

    def test_accepts_report_wrapper_and_cvss_alias(self):
        result = analyze(
            "vulnerability",
            '{"findings":[{"cve":"CVE-EXAMPLE","cvss_score":8.0,"name":"lib"}]}',
        )
        self.assertEqual(result["indicators"][0]["title"], "CVE-EXAMPLE")

    def test_rejects_malformed_report_shapes_and_non_finite_scores(self):
        invalid_reports = (
            '{"findings":null}',
            '[null]',
            '[{"cvss":true}]',
            '[{"cvss":NaN}]',
            '[{"cvss":Infinity}]',
            '[{"cvss":"7.5"}]',
            '[{"cvss":10.1}]',
        )
        for report in invalid_reports:
            with self.subTest(report=report), self.assertRaises(AnalysisError):
                analyze("vulnerability", report)

    def test_rejects_oversized_report(self):
        with self.assertRaises(AnalysisError):
            analyze("vulnerability", " " * 60_001)


if __name__ == "__main__":
    unittest.main()
