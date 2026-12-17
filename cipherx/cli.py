"""Command-line entry point for CipherX Labs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import AnalysisError, analyze
from .server import serve


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cipherx", description="Local-first phishing and vulnerability triage.")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("analyze", help="Analyze a URL, email text, or vulnerability JSON report.")
    check.add_argument("--type", choices=("url", "email", "vulnerability"), required=True)
    source = check.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="Text to analyze.")
    source.add_argument("--file", type=Path, help="Read analysis text from a file.")
    commands.add_parser("serve", help="Start the local web dashboard.")
    commands.choices["serve"].add_argument("--host", default="127.0.0.1")
    commands.choices["serve"].add_argument("--port", type=int, default=8000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "serve":
        serve(args.host, args.port)
        return 0
    try:
        text = args.input if args.input is not None else args.file.read_text(encoding="utf-8")
        result = analyze(args.type, text)
    except (OSError, AnalysisError) as exc:
        print(f"cipherx: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
