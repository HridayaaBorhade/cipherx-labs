"""Static, heuristic analysis for phishing indicators and vulnerability reports."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from typing import Literal, TypedDict
from urllib.parse import SplitResult, urlsplit

MAX_URL_LENGTH = 2_048
MAX_EMAIL_LENGTH = 20_000
MAX_REPORT_LENGTH = 60_000
MAX_FINDINGS = 500

AnalysisType = Literal["url", "email", "vulnerabilities"]


class AnalysisError(ValueError):
    """Raised when an analysis request cannot be interpreted safely."""


class Indicator(TypedDict):
    """One explainable heuristic signal contributing to an analysis."""

    title: str
    detail: str
    points: int


class AnalysisResult(TypedDict):
    """Stable result shape returned by the library and dashboard API."""

    type: AnalysisType
    score: int
    severity: Literal["Low", "Moderate", "High"]
    verdict: str
    summary: str
    indicators: list[Indicator]
    disclaimer: str


_URL_RE = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NUMERIC_HOST_LABEL_RE = re.compile(r"(?:[0-9]+|0x[0-9a-f]+)\Z", re.IGNORECASE)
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
_SEVERITY_POINTS = {
    "critical": 60,
    "high": 40,
    "medium": 20,
    "moderate": 20,
    "low": 8,
}


def _result(
    kind: AnalysisType,
    score: int,
    indicators: list[Indicator],
    summary: str,
) -> AnalysisResult:
    bounded_score = max(0, min(100, score))
    if bounded_score >= 50:
        severity: Literal["Low", "Moderate", "High"] = "High"
    elif bounded_score >= 25:
        severity = "Moderate"
    else:
        severity = "Low"
    return {
        "type": kind,
        "score": bounded_score,
        "severity": severity,
        "verdict": (
            "Needs review" if bounded_score >= 25 else "No strong indicators found"
        ),
        "summary": summary,
        "indicators": indicators,
        "disclaimer": (
            "Heuristic triage only; this result is not proof of safety "
            "or maliciousness."
        ),
    }


def _indicator(title: str, detail: str, points: int) -> Indicator:
    return {"title": title, "detail": detail, "points": points}


def _parse_url(value: str) -> tuple[SplitResult, str, bool]:
    """Parse an HTTP(S) URL and return its canonical ASCII hostname."""
    raw = value.strip()
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise AnalysisError(f"Provide a URL between 1 and {MAX_URL_LENGTH} characters.")
    if any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in raw
    ):
        raise AnalysisError("A URL cannot contain whitespace or control characters.")
    if "\\" in raw:
        raise AnalysisError("Backslashes are not allowed in URLs; use forward slashes.")

    has_http_scheme = re.match(r"^https?://", raw, re.IGNORECASE) is not None
    if not has_http_scheme:
        scheme_match = _SCHEME_RE.match(raw)
        remainder = raw[scheme_match.end() :] if scheme_match else ""
        is_bare_host_with_port = bool(
            scheme_match and re.fullmatch(r"\d+(?:[/?#].*)?", remainder)
        )
        if (scheme_match and not is_bare_host_with_port) or "://" in raw:
            raise AnalysisError("Only HTTP and HTTPS URLs are supported.")
        candidate = f"https://{raw}"
    else:
        candidate = raw

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise AnalysisError("The URL could not be parsed.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise AnalysisError("Enter a valid HTTP or HTTPS URL.")

    try:
        ipaddress.ip_address(hostname)
        is_ip_address = True
        ascii_hostname = hostname.lower()
    except ValueError:
        is_ip_address = False
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise AnalysisError("The URL hostname is invalid.") from exc
        labels = ascii_hostname.split(".")
        if (
            len(ascii_hostname) > 253
            or not ascii_hostname
            or any(not _HOST_LABEL_RE.fullmatch(label) for label in labels)
        ):
            raise AnalysisError("The URL hostname is invalid.")

    return parsed, ascii_hostname, is_ip_address


def analyze_url(value: str) -> AnalysisResult:
    """Identify static URL patterns that merit human review; never fetch the URL."""
    if not isinstance(value, str):
        raise AnalysisError("Analysis input must be text.")
    parsed, hostname, is_ip_address = _parse_url(value)
    indicators: list[Indicator] = []
    score = 0

    if parsed.scheme.lower() == "http":
        indicators.append(
            _indicator(
                "Unencrypted connection",
                "The URL uses HTTP rather than HTTPS.",
                15,
            )
        )
        score += 15
    if parsed.username is not None or parsed.password is not None:
        indicators.append(
            _indicator(
                "Embedded credentials",
                "The URL contains user-info before the host.",
                25,
            )
        )
        score += 25
    if is_ip_address:
        indicators.append(
            _indicator(
                "IP address host",
                "The URL uses a numeric IP address instead of a domain name.",
                20,
            )
        )
        score += 20
    elif all(
        _NUMERIC_HOST_LABEL_RE.fullmatch(label)
        for label in hostname.rstrip(".").split(".")
    ):
        indicators.append(
            _indicator(
                "Numeric-looking hostname",
                (
                    "Nonstandard numeric host formats can be interpreted differently "
                    "by URL consumers; verify the destination."
                ),
                20,
            )
        )
        score += 20
    if "xn--" in hostname:
        indicators.append(
            _indicator(
                "Internationalized hostname",
                (
                    "The hostname contains punycode; verify the displayed "
                    "domain carefully."
                ),
                20,
            )
        )
        score += 20
    if hostname in _SHORTENERS:
        indicators.append(
            _indicator(
                "URL shortener",
                "The destination is obscured by a known URL-shortening domain.",
                15,
            )
        )
        score += 15
    if len(hostname.split(".")) >= 5:
        indicators.append(
            _indicator(
                "Deeply nested hostname",
                (
                    "The hostname has many subdomains, which can obscure its "
                    "registered domain."
                ),
                10,
            )
        )
        score += 10
    term = next(
        (
            term
            for term in _SUSPICIOUS_TERMS
            if term in f"{hostname}{parsed.path}".lower()
        ),
        None,
    )
    if term:
        indicators.append(
            _indicator(
                "Sensitive-action wording",
                f"The hostname or path includes “{term}”.",
                10,
            )
        )
        score += 10
    if not indicators:
        return _result(
            "url", 0, [], "No configured URL risk indicators were detected."
        )
    return _result(
        "url",
        score,
        indicators,
        "Review the URL and confirm its destination through a trusted channel.",
    )


def analyze_email(value: str) -> AnalysisResult:
    """Identify phishing-style language and links in supplied email text."""
    if not isinstance(value, str):
        raise AnalysisError("Analysis input must be text.")
    text = value.strip()
    if not text or len(text) > MAX_EMAIL_LENGTH:
        raise AnalysisError(
            f"Provide email text between 1 and {MAX_EMAIL_LENGTH} characters."
        )
    indicators: list[Indicator] = []
    score = 0

    if _URGENCY_RE.search(text):
        indicators.append(
            _indicator(
                "Urgent or threatening language",
                "The message pressures the reader to act quickly.",
                20,
            )
        )
        score += 20
    if _CREDENTIAL_RE.search(text):
        indicators.append(
            _indicator(
                "Account or credential request",
                (
                    "The message mentions sign-in, credentials, or sensitive "
                    "account details."
                ),
                25,
            )
        )
        score += 25

    links = _URL_RE.findall(text)
    if links:
        indicators.append(
            _indicator(
                "Links included",
                (
                    f"The message contains {len(links)} HTTP(S) link(s); inspect "
                    "destinations before opening."
                ),
                10,
            )
        )
        score += 10

    has_shortened_link = False
    for link in links:
        try:
            _, hostname, _ = _parse_url(link.rstrip(".,;:!?)"))
        except AnalysisError:
            continue
        if hostname in _SHORTENERS:
            has_shortened_link = True
            break
    if has_shortened_link:
        indicators.append(
            _indicator(
                "Shortened link",
                "At least one link hides its final destination.",
                15,
            )
        )
        score += 15

    if not indicators:
        return _result(
            "email",
            0,
            [],
            "No configured phishing indicators were detected in the supplied text.",
        )
    return _result(
        "email",
        score,
        indicators,
        "Treat unexpected requests for credentials or urgent action with caution.",
    )


def _reject_json_constant(value: str) -> None:
    raise AnalysisError(f"Non-standard JSON value {value!r} is not allowed.")


def _findings_from_report(value: str) -> list[dict[str, object]]:
    if not isinstance(value, str):
        raise AnalysisError("Analysis input must be text.")
    if not value.strip() or len(value) > MAX_REPORT_LENGTH:
        raise AnalysisError(
            f"Provide JSON report text between 1 and {MAX_REPORT_LENGTH} characters."
        )
    try:
        report = json.loads(value, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise AnalysisError(
            f"Vulnerability input must be valid JSON: {exc.msg}."
        ) from exc

    if isinstance(report, dict):
        if "findings" in report:
            findings = report["findings"]
        elif "vulnerabilities" in report:
            findings = report["vulnerabilities"]
        else:
            findings = [report]
    else:
        findings = report
    if not isinstance(findings, list):
        raise AnalysisError(
            "Expected a JSON array or an object containing a findings array."
        )
    if len(findings) > MAX_FINDINGS:
        raise AnalysisError(f"A report may contain at most {MAX_FINDINGS} findings.")
    if any(not isinstance(item, dict) for item in findings):
        raise AnalysisError("Each vulnerability finding must be a JSON object.")
    return findings


def _report_text(finding: dict[str, object], *keys: str, default: str) -> str:
    for key in keys:
        value = finding.get(key)
        if value is not None:
            if not isinstance(value, str):
                raise AnalysisError(f"Finding field {key!r} must be text.")
            return value.strip()[:200]
    return default


def analyze_vulnerabilities(value: str) -> AnalysisResult:
    """Prioritize supplied scanner findings without verifying CVE data or scanning."""
    findings = _findings_from_report(value)
    indicators: list[Indicator] = []
    score = 0

    for finding in findings:
        raw_severity = finding.get("severity", "")
        if not isinstance(raw_severity, str):
            raise AnalysisError("Finding severity values must be text.")
        severity = raw_severity.strip().lower()
        raw_cvss = finding.get("cvss")
        if raw_cvss is None:
            raw_cvss = finding.get("cvss_score")
        if raw_cvss is not None:
            if isinstance(raw_cvss, bool) or not isinstance(raw_cvss, (int, float)):
                raise AnalysisError("CVSS values must be numeric.")
            cvss = float(raw_cvss)
            if not math.isfinite(cvss) or not 0 <= cvss <= 10:
                raise AnalysisError("CVSS values must be finite and between 0 and 10.")
            points = 60 if cvss >= 9 else 40 if cvss >= 7 else 20 if cvss >= 4 else 8
        else:
            cvss = None
            points = _SEVERITY_POINTS.get(severity, 0)
        if points == 0:
            continue

        identifier = _report_text(
            finding, "id", "cve", default="Unspecified finding"
        )
        package = _report_text(
            finding, "package", "name", default="package not specified"
        )
        fixed_version = _report_text(finding, "fixed_version", default="")
        detail = f"{package}: {severity or 'severity not supplied'}"
        if cvss is not None:
            detail += f", CVSS {cvss:g}"
        if fixed_version:
            detail += f"; upgrade to {fixed_version}"
        indicators.append(_indicator(identifier, detail, points))
        score = min(100, score + points)

    if not findings:
        summary = "The report contains no vulnerability findings."
    elif not indicators:
        summary = (
            "No high-priority severity or CVSS findings were identified in the report."
        )
    else:
        summary = (
            f"Found {len(indicators)} finding(s) with actionable severity "
            "or CVSS indicators."
        )
    return _result("vulnerabilities", score, indicators, summary)


def analyze(kind: str, value: str) -> AnalysisResult:
    """Analyze text without fetching URLs, executing files, or making network calls."""
    if not isinstance(value, str):
        raise AnalysisError("Analysis input must be text.")
    if not isinstance(kind, str):
        raise AnalysisError("Type must be url, email, or vulnerability.")

    normalized_kind = kind.strip().casefold()
    analyzers = {
        "url": analyze_url,
        "email": analyze_email,
        "vulnerability": analyze_vulnerabilities,
        "vulnerabilities": analyze_vulnerabilities,
    }
    try:
        analyzer = analyzers[normalized_kind]
    except KeyError as exc:
        raise AnalysisError("Type must be url, email, or vulnerability.") from exc
    return analyzer(value)
