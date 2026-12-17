"""Command-line entry point for CipherX Labs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import (
    MAX_EMAIL_LENGTH,
    MAX_REPORT_LENGTH,
    MAX_URL_LENGTH,
    AnalysisError,
    analyze,
)
from .server import serve


_INPUT_LIMITS = {
    "url": MAX_URL_LENGTH,
    "email": MAX_EMAIL_LENGTH,
    "vulnerability": MAX_REPORT_LENGTH,
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cipherx",
        description="Local-first phishing and vulnerability triage.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser(
        "analyze",
        help="Analyze a URL, email text, or vulnerability JSON report.",
    )
    check.add_argument(
        "--type",
        choices=("url", "email", "vulnerability"),
        required=True,
    )
    source = check.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="Text to analyze.")
    source.add_argument("--file", type=Path, help="Read analysis text from a file.")
    commands.add_parser("serve", help="Start the local web dashboard.")
    commands.choices["serve"].add_argument(
        "--host",
        default="127.0.0.1",
        help=(
            "Interface to bind (default: 127.0.0.1; non-loopback hosts expose "
            "the dashboard)."
        ),
    )
    commands.choices["serve"].add_argument("--port", type=int, default=8000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "serve":
        try:
            serve(args.host, args.port)
        except (OSError, ValueError) as exc:
            print(f"cipherx: could not start dashboard: {exc}", file=sys.stderr)
            return 2
        return 0
    try:
        if args.input is not None:
            text = args.input
        else:
            limit = _INPUT_LIMITS[args.type]
            with args.file.open("r", encoding="utf-8") as input_file:
                text = input_file.read(limit + 1)
            if len(text) > limit:
                raise AnalysisError(f"Input file must not exceed {limit} characters.")
        result = analyze(args.type, text)
    except (OSError, UnicodeError, AnalysisError) as exc:
        print(f"cipherx: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
