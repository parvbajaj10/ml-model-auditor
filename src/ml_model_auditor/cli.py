"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .findings import Severity
from .report import render_json, render_sarif, render_text
from .scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ml-model-auditor",
        description="Scan ML model files for unsafe deserialization and code-execution risks. "
                    "Files are analyzed statically and never loaded or executed.",
    )
    p.add_argument("paths", nargs="+", help="model files or directories to scan")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--all-files", action="store_true",
                   help="scan every file in a directory, not just known model extensions")
    p.add_argument("--fail-on", choices=[str(s) for s in Severity], default="high",
                   help="exit 1 if any finding is at or above this severity (default: high)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    reports = []
    for path in args.paths:
        if not Path(path).exists():
            print(f"ml-model-auditor: no such path: {path}", file=sys.stderr)
            return 2
        reports.extend(scan_path(path, all_files=args.all_files))

    if args.format == "json":
        out = render_json(reports)
    elif args.format == "sarif":
        out = render_sarif(reports)
    else:
        out = None

    if out is not None:
        (Path(args.output).write_text(out + "\n") if args.output else print(out))
    elif args.output:
        with open(args.output, "w") as fh:
            render_text(reports, fh)
    else:
        render_text(reports)

    threshold = Severity.parse(args.fail_on)
    return 1 if any(r.severity >= threshold for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
