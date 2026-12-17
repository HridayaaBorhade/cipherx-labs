"""Static, heuristic analysis for phishing indicators and vulnerability reports."""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit


class AnalysisError(ValueError):
    """Raised when an analysis request cannot be interpreted safely."""


_URL_RE = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
_URGENCY_RE = re.compile(
    r"\b(urgent|immediately|within\s+\d+\s+hours?|act\s+now|suspended|"
    r"unusual\s+activity|final\s+warning)\b",
    re.IGNORECASE,
)
_CREDENTIAL_RE = re.compile(
    r"\b(password|passcode|sign[\s-]?in|log[\s-]?in|credentials?|"
    r"verify\s+(?:your\s+)?account|payment\s+details?)\b",
    re.IGNORECASE,
)
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly"}
_SUSPICIOUS_TERMS = (
    "account",
    "login",
    "signin",
    "verify",
    "secure",
    "password",
    "wallet",
    "update",
)


def _result(kind: str, score: int, indicators: list[dict], summary: str) -> dict:
    score = max(0, min(100, score))
    severity = "High" if score >= 50 else "Moderate" if score >= 25 else "Low"
    verdict = "Needs review" if score >= 25 else "No strong indicators found"
    return {
        "type": kind,
        "score": score,
        "severity": severity,
        "verdict": verdict,
        "summary": summary,
        "indicators": indicators,
        "disclaimer": "Heuristic triage only; this result is not proof of safety or maliciousness.",
    }


def _indicator(title: str, detail: str, points: int) -> dict:
    return {"title": title, "detail": detail, "points": points}


def analyze_url(value: str) -> dict:
    raw = value.strip()
    if not raw or len(raw) > 2048:
        raise AnalysisError("Provide a URL between 1 and 2048 characters.")
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").rstrip(".").lower()
        _ = parsed.port
    except ValueError as exc:
        raise AnalysisError("The URL could not be parsed.") from exc
    if parsed.scheme not in {"http", "https"} or not hostname:
        raise AnalysisError("Enter a valid HTTP or HTTPS URL.")

    indicators = []
    score = 0
    if parsed.scheme == "http":
        indicators.append(_indicator("Unencrypted connection", "The URL uses HTTP rather than HTTPS.", 15))
        score += 15
    if parsed.username is not None or parsed.password is not None:
        indicators.append(_indicator("Embedded credentials", "The URL contains user-info before the host.", 25))
        score += 25
    try:
        ipaddress.ip_address(hostname)
        indicators.append(_indicator("IP address host", "The URL uses a numeric IP address instead of a domain name.", 20))
        score += 20
    except ValueError:
        pass
    if "xn--" in hostname:
        indicators.append(_indicator("Internationalized hostname", "The hostname contains punycode; verify the displayed domain carefully.", 20))
        score += 20
    if hostname in _SHORTENERS:
        indicators.append(_indicator("URL shortener", "The destination is obscured by a known URL-shortening domain.", 15))
        score += 15
    labels = hostname.split(".")
    if len(labels) >= 5:
        indicators.append(_indicator("Deeply nested hostname", "The hostname has many subdomains, which can obscure its registered domain.", 10))
        score += 10
    term = next((term for term in _SUSPICIOUS_TERMS if term in f"{hostname}{parsed.path}".lower()), None)
    if term:
        indicators.append(_indicator("Sensitive-action wording", f"The hostname or path includes “{term}”.", 10))
        score += 10
    if not indicators:
        return _result("url", 0, [], "No configured URL risk indicators were detected.")
    return _result("url", score, indicators, "Review the URL and confirm its destination through a trusted channel.")


def analyze_email(value: str) -> dict:
    text = value.strip()
    if not text or len(text) > 20_000:
        raise AnalysisError("Provide email text between 1 and 20000 characters.")
    indicators = []
    score = 0
    if _URGENCY_RE.search(text):
        indicators.append(_indicator("Urgent or threatening language", "The message pressures the reader to act quickly.", 20))
        score += 20
    if _CREDENTIAL_RE.search(text):
        indicators.append(_indicator("Account or credential request", "The message mentions sign-in, credentials, or sensitive account details.", 25))
        score += 25
    links = _URL_RE.findall(text)
    if links:
        indicators.append(_indicator("Links included", f"The message contains {len(links)} HTTP(S) link(s); inspect destinations before opening.", 10))
        score += 10
    short_links = []
    for link in links:
        try:
            hostname = (urlsplit(link).hostname or "").lower()
        except ValueError:
            continue
        if hostname in _SHORTENERS:
            short_links.append(link)
    if short_links:
        indicators.append(_indicator("Shortened link", "At least one link hides its final destination.", 15))
        score += 15
    if not indicators:
        return _result("email", 0, [], "No configured phishing indicators were detected in the supplied text.")
    return _result("email", score, indicators, "Treat unexpected requests for credentials or urgent action with caution.")


def _findings_from_report(value: str) -> list[dict]:
    try:
        report = json.loads(value)
    except json.JSONDecodeError as exc:
        raise AnalysisError(f"Vulnerability input must be valid JSON: {exc.msg}.") from exc
    if isinstance(report, dict):
        findings = report.get("findings", report.get("vulnerabilities"))
        if findings is None:
            findings = [report]
    else:
        findings = report
    if not isinstance(findings, list):
        raise AnalysisError("Expected a JSON array or an object containing a findings array.")
    if len(findings) > 500:
        raise AnalysisError("A report may contain at most 500 findings.")
    if any(not isinstance(item, dict) for item in findings):
        raise AnalysisError("Each vulnerability finding must be a JSON object.")
    return findings


def analyze_vulnerabilities(value: str) -> dict:
    findings = _findings_from_report(value)
    indicators = []
    score = 0
    for finding in findings:
        severity = str(finding.get("severity", "")).lower()
        raw_cvss = finding.get("cvss", finding.get("cvss_score"))
        try:
            cvss = float(raw_cvss) if raw_cvss is not None else None
        except (TypeError, ValueError):
            raise AnalysisError("CVSS values must be numeric.")
        if cvss is not None and not 0 <= cvss <= 10:
            raise AnalysisError("CVSS values must be between 0 and 10.")
        if cvss is not None:
            points = 60 if cvss >= 9 else 40 if cvss >= 7 else 20 if cvss >= 4 else 8
        else:
            points = {"critical": 60, "high": 40, "medium": 20, "moderate": 20, "low": 8}.get(severity, 0)
        if points == 0:
            continue
        identifier = str(finding.get("id") or finding.get("cve") or "Unspecified finding")
        package = str(finding.get("package") or finding.get("name") or "package not specified")
        fixed = finding.get("fixed_version")
        detail = f"{package}: {severity or 'severity not supplied'}"
        if cvss is not None:
            detail += f", CVSS {cvss:g}"
        if fixed:
            detail += f"; upgrade to {fixed}"
        indicators.append(_indicator(identifier, detail, points))
        score = min(100, score + points)
    if not findings:
        summary = "The report contains no vulnerability findings."
    elif not indicators:
        summary = "No high-priority severity or CVSS findings were identified in the report."
    else:
        summary = f"Found {len(indicators)} finding(s) with actionable severity or CVSS indicators."
    return _result("vulnerabilities", score, indicators, summary)


def analyze(kind: str, value: str) -> dict:
    """Analyze supplied text without fetching URLs, executing files, or making network calls."""
    if not isinstance(value, str):
        raise AnalysisError("Analysis input must be text.")
    analyzers = {
        "url": analyze_url,
        "email": analyze_email,
        "vulnerability": analyze_vulnerabilities,
        "vulnerabilities": analyze_vulnerabilities,
    }
    try:
        analyzer = analyzers[kind.lower()]
    except (AttributeError, KeyError) as exc:
        raise AnalysisError("Type must be url, email, or vulnerability.") from exc
    return analyzer(value)
