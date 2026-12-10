"""Text, JSON and SARIF reporters."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .findings import SECURITY_SEVERITY, FileReport, Severity

REPO = "https://github.com/parvbajaj10/ml-model-auditor"
_COLOR = {
    "dangerous": "\033[1;31m", "suspicious": "\033[33m", "safe": "\033[32m", "error": "\033[35m",
}
_RESET, _DIM, _BOLD = "\033[0m", "\033[2m", "\033[1m"

RULE_HELP = {
    "unsafe-global": "A pickle that references os/subprocess/builtins.eval and friends can run code the moment it is loaded.",
    "gadget-primitive": "getattr/setattr-style primitives are the usual first hop of a deserialization gadget chain.",
    "reduce-call": "The pickle invokes a global via __reduce__/__setstate__; normal for many models, but confirm the callables.",
    "keras-lambda-layer": "Keras Lambda layers store marshalled Python that runs on model load.",
    "suspicious-global": "References a callable sometimes abused in gadget chains.",
    "safe-format": "A serialization format that by design carries no executable code.",
}


def _use_color(stream: TextIO) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ


def summary(reports: list[FileReport]) -> dict[str, int]:
    out = {"dangerous": 0, "suspicious": 0, "safe": 0, "error": 0}
    for r in reports:
        out[r.verdict] = out.get(r.verdict, 0) + 1
    return out


def render_text(reports: list[FileReport], stream: TextIO = sys.stdout) -> None:
    color = _use_color(stream)

    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    for r in sorted(reports, key=lambda r: (-r.severity, r.path)):
        tag = r.verdict.upper()
        stream.write(f"{c(_COLOR.get(r.verdict, ''), f'{tag:<10}')}{c(_BOLD, r.path)}  {c(_DIM, f'[{r.format}]')}\n")
        if r.error:
            stream.write(f"           error: {r.error}\n")
        for f in sorted(r.findings, key=lambda f: -f.severity):
            if f.severity == Severity.INFO and r.verdict == "safe":
                continue
            where = f" ({f.member})" if f.member else ""
            stream.write(f"           {str(f.severity).upper()}: {f.message}{where}\n")
            if f.detail:
                stream.write(c(_DIM, f"             {f.detail}\n"))
    s = summary(reports)
    stream.write("\n" + c(_BOLD, "Summary: ")
                 + f"{s['dangerous']} dangerous, {s['suspicious']} suspicious, "
                   f"{s['safe']} safe, {s['error']} error\n")


def render_json(reports: list[FileReport]) -> str:
    return json.dumps({
        "tool": "ml-model-auditor",
        "version": __version__,
        "summary": summary(reports),
        "reports": [r.to_dict() for r in reports],
    }, indent=2)


def _sarif_level(sev: Severity) -> str:
    return "error" if sev >= Severity.HIGH else "warning" if sev >= Severity.LOW else "note"


def _uri(path: str) -> str:
    try:
        return Path(path).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return Path(path).resolve().as_uri()


def render_sarif(reports: list[FileReport]) -> str:
    rule_ids = sorted({f.rule for r in reports for f in r.findings})
    rules = [{
        "id": rid,
        "shortDescription": {"text": rid.replace("-", " ")},
        "fullDescription": {"text": RULE_HELP.get(rid, rid)},
        "helpUri": f"{REPO}#rules",
        "properties": {"tags": ["security", "ml-supply-chain", "deserialization"]},
    } for rid in rule_ids]
    index = {rid: i for i, rid in enumerate(rule_ids)}
    results = []
    for r in reports:
        for f in r.findings:
            if f.severity < Severity.LOW:
                continue
            results.append({
                "ruleId": f.rule,
                "ruleIndex": index[f.rule],
                "level": _sarif_level(f.severity),
                "message": {"text": f.message + (f" [{f.member}]" if f.member else "")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(f.path)},
                                                    "region": {"startLine": 1}}}],
                "properties": {"security-severity": SECURITY_SEVERITY[f.severity]},
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "ml-model-auditor", "version": __version__,
                                      "informationUri": REPO, "rules": rules}},
                  "results": results}],
    }, indent=2)
