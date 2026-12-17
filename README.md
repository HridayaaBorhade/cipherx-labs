# CipherX Labs

**A local-first, explainable toolkit for defensive security triage.**

CipherX Labs helps analysts review suspicious URLs, phishing-style email text, and vulnerability findings supplied as JSON. Use the same small Python analysis library from a command-line interface or a browser dashboard served on your own machine.

CipherX is a triage aid, not a verdict engine. Its rules and scores are heuristic, have not been calibrated against a representative labeled dataset, and do not establish that an artifact is malicious or safe.

## What it does

| Input | Analysis | What a signal means |
| --- | --- | --- |
| URL | Checks URL structure and selected hostname/path patterns: HTTP, embedded user-info, IP or numeric-looking hosts, punycode, known shorteners, deeply nested hostnames, and sensitive-action wording. | A pattern worth a closer look; it does not confirm the destination or its reputation. |
| Email text | Checks for selected urgency and credential-request language, HTTP(S) links, and known shortener hosts. | Text overlaps a phishing-style heuristic; the message has not been authenticated. |
| Vulnerability JSON | Prioritizes supplied severity or CVSS values and includes finding/package/fix identifiers where supplied. | A scanner report entry to review; CipherX does not validate the report or scan dependencies. |

Each result includes a bounded score, severity band, summary, and the individual signals with their point contributions. The rules are intentionally visible and do not use a trained model.

## Quick start

Requires Python 3.10 or later. There are no runtime third-party dependencies.

```bash
git clone https://github.com/HridayaaBorhade/cipherx-labs.git
cd cipherx-labs
python -m venv .venv
```

Activate the virtual environment before installing:

```bash
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
```

Then install and run a command:

```bash
python -m pip install .
python -m cipherx.cli analyze --type url --input "http://192.0.2.10/account/verify"
python -m cipherx.cli analyze --type email --file message.txt
python -m cipherx.cli analyze --type vulnerability --file findings.json
```

After installation, use the `cipherx` command, for example `cipherx analyze --type url --input "https://example.com"`.

Start the browser dashboard:

```bash
python -m cipherx.cli serve
```

Then open [http://127.0.0.1:8000](http://127.0.0.1:8000). The server binds to loopback by default. It is a lightweight development dashboard, not a hardened public-facing web service; do not bind it to a network interface you do not trust.

## Vulnerability report input

Pass a JSON array, or an object containing a `findings` or `vulnerabilities` array. Findings may include `id`/`cve`, `package`/`name`, `severity`, `cvss`/`cvss_score`, and `fixed_version`.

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

CVSS values must be finite JSON numbers from 0 to 10. Severity-only findings accept `critical`, `high`, `medium`, `moderate`, and `low`. Reports are limited to 60,000 characters and 500 findings. CipherX does not discover vulnerabilities, resolve identifiers, verify fixed versions, or contact a vulnerability database.

## Scores and severity

Scores add points for configured indicators and cap at 100. URL and email rules use fixed point values defined in `cipherx/analyzer.py`. Vulnerability findings use CVSS when supplied (9.0+, 7.0+, 4.0+, or below 4.0) and otherwise use the supplied severity. Bands are:

| Score | Band |
| ---: | --- |
| 0–24 | Low |
| 25–49 | Moderate |
| 50–100 | High |

These are prioritization categories, **not probabilities, measured accuracy, or a substitute for analyst judgment**. A low score means only that this version's configured rules did not find many signals.

## Python API

```python
from cipherx import AnalysisError, analyze

try:
    result = analyze("url", "http://192.0.2.10/login")
except AnalysisError as error:
    print(f"Input needs attention: {error}")
else:
    print(result["severity"], result["score"])
    for indicator in result["indicators"]:
        print(indicator["title"], indicator["detail"])
```

Supported analysis types are `url`, `email`, and `vulnerability` (also `vulnerabilities`). Inputs are text. URL, email, and report limits are 2,048, 20,000, and 60,000 characters respectively.

## Dashboard behavior

The local dashboard posts JSON to `POST /api/analyze` and exposes `GET /api/health`. Inputs are analyzed in memory and are not saved by the application. URL analysis never opens a link, email analysis inspects links as text, and no files are executed. The dashboard applies same-origin checks, request-size limits, a restrictive content security policy, and no-store response headers.

Binding the server to a non-loopback address exposes the dashboard without authentication or TLS. Keep the default loopback binding unless you understand and accept that risk.

## Development

Run the deterministic unit and HTTP API tests with the Python standard library:

```bash
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs that suite across the supported Python 3.10–3.13 versions. The project uses `unittest`; installing a separate test framework is not required.

## Scope and responsible use

CipherX Labs is intended for defensive review of artifacts you are authorized to inspect. It does **not** perform malware execution or detonation, penetration testing, exploitation, live website inspection, URL fetching, dependency scanning, or threat-intelligence lookups. Its indicators can produce false positives and false negatives. Follow your organization's incident response and vulnerability management processes before taking action.

## License

MIT. See [LICENSE](LICENSE).
