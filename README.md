# CipherX Labs

CipherX Labs is a defensive, local-first threat triage toolkit for suspicious URLs, phishing-style email text, and vulnerability scan reports. It includes a Python library, command-line interface, and browser dashboard served locally.

> **Scope:** This project performs explainable heuristic analysis of supplied text and scanner findings. It does not execute files, fetch URLs, inspect live websites, or replace endpoint protection or a security review. A low score is not proof that an artifact is safe.

## Features

- **URL triage:** flags HTTP, embedded URL credentials, numeric-IP hosts, punycode, URL shorteners, deeply nested hostnames, and sensitive-action wording.
- **Email triage:** checks for urgency, account/credential requests, and links without opening those links.
- **Vulnerability triage:** accepts JSON findings with severity/CVSS values and optional package/fixed-version fields.
- **Explainable scoring:** returns an indicator list, a bounded 0–100 score, a severity band, and a cautious summary.
- **Local dashboard and CLI:** no external analysis service or runtime dependency is required.

## Quick start

Requires Python 3.10 or later.

```bash
python -m cipherx.cli analyze --type url --input "http://192.0.2.10/account/verify"
python -m cipherx.cli analyze --type email --file message.txt
python -m cipherx.cli analyze --type vulnerability --file findings.json
python -m cipherx.cli serve
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) for the dashboard. The server binds to loopback by default. Keep it local; do not expose this development server to an untrusted network.

Install the optional command wrapper with:

```bash
python -m pip install .
cipherx analyze --type url --input "https://example.com"
```

## Vulnerability report format

Pass a JSON array or an object containing a `findings` (or `vulnerabilities`) array:

```json
[
  {
    "id": "CVE-0000-0000",
    "package": "example-library",
    "severity": "high",
    "cvss": 7.5,
    "fixed_version": "2.1.0"
  }
]
```

CVSS values must be numeric and between 0 and 10. Severity-only findings may use `critical`, `high`, `medium`, `moderate`, or `low`. The tool prioritizes report entries; it does not scan dependencies or verify CVE data itself.

## Scoring

Signals add heuristic points, capped at 100. Scores below 25 are Low, 25–49 Moderate, and 50+ High. The bands are prioritization aids, not calibrated probabilities. No trained classifier, labeled benchmark, or accuracy guarantee is included; performance must be measured against a representative, independently labeled dataset before making accuracy claims.

## Development

```bash
python -m unittest discover -s tests -v
```

The analysis library is available as:

```python
from cipherx import analyze

result = analyze("url", "http://192.0.2.10/login")
print(result["severity"], result["indicators"])
```

## Safety and privacy

Inputs are processed by the local Python process and are not persisted by the application. URL analysis is string-only; email links are not fetched. The dashboard uses no third-party analysis APIs. Review any artifact through your organization’s established incident-response process.
