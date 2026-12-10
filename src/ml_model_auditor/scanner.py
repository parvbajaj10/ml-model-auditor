"""Turn format detection + pickle analysis into findings per file."""

from __future__ import annotations

from pathlib import Path

from . import formats, pickle_scan
from .findings import FileReport, Finding, Severity

MODEL_SUFFIXES = {
    ".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".npy", ".npz", ".joblib",
    ".safetensors", ".gguf", ".h5", ".keras", ".pb", ".model", ".dat", ".pck",
}
MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024
CONVERT = "Re-save the model as safetensors, or load with a code-free loader; never load this file with pickle/torch.load from an untrusted source."


def _pickle_findings(path: str, member: str, data: bytes) -> list[Finding]:
    a = pickle_scan.analyze(data)
    out: list[Finding] = []
    for module, name, reason in a.dangerous:
        out.append(Finding(
            "unsafe-global", Severity.CRITICAL,
            f"pickle references a dangerous global: {module}.{name}",
            path, detail=reason, member=member, remediation=CONVERT))
    if a.gadget:
        g = ", ".join(f"{m}.{n}" for m, n in a.gadget)
        out.append(Finding(
            "gadget-primitive", Severity.MEDIUM,
            f"pickle references gadget primitive(s): {g}",
            path, detail="common first hop of a deserialization gadget chain",
            member=member, remediation=CONVERT))
    if a.has_call and not a.dangerous and not a.gadget:
        out.append(Finding(
            "reduce-call", Severity.LOW,
            "pickle calls a global via __reduce__/__setstate__",
            path, detail="expected for many models; confirm the callables are benign",
            member=member))
    if a.suspicious:
        s = ", ".join(f"{m}.{n}" for m, n in a.suspicious)
        out.append(Finding(
            "suspicious-global", Severity.LOW,
            f"pickle references {s}", path, member=member))
    if a.parse_error:
        out.append(Finding(
            "parse-error", Severity.INFO,
            f"could not fully disassemble the pickle: {a.parse_error}",
            path, member=member))
    return out


def scan_file(path: str | Path) -> FileReport:
    p = Path(path)
    report = FileReport(path=str(p))
    try:
        size = p.stat().st_size
        if size > MAX_FILE_BYTES:
            report.error = f"file too large ({size} bytes)"
            return report
        data = p.read_bytes()
    except OSError as exc:
        report.error = exc.strerror or str(exc)
        return report

    fmt = formats.detect(p, data)
    report.format = fmt.format
    if fmt.error:
        report.error = fmt.error
        return report

    if fmt.keras_lambda:
        report.findings.append(Finding(
            "keras-lambda-layer", Severity.HIGH,
            "Keras model contains a Lambda layer, which executes arbitrary Python on load",
            str(p), detail="Lambda layer bodies are marshalled code",
            remediation="Replace Lambda layers with named layers, or load only from a trusted source."))
    if fmt.format == "keras-h5":
        report.findings.append(Finding(
            "keras-h5-review", Severity.LOW,
            "HDF5 Keras model: Lambda layers (if any) run code on load and need h5py to inspect",
            str(p), remediation="Convert to the .keras v3 format and re-scan, or review with h5py."))

    for ep in fmt.pickles:
        report.findings.extend(_pickle_findings(str(p), ep.member, ep.data))

    if fmt.safe_format and not report.findings:
        report.findings.append(Finding(
            "safe-format", Severity.INFO,
            f"{fmt.format}: {fmt.note}", str(p)))
    return report


def iter_model_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in MODEL_SUFFIXES:
            yield p


def scan_path(path: str | Path, all_files: bool = False) -> list[FileReport]:
    root = Path(path)
    reports: list[FileReport] = []
    if root.is_dir():
        files = (p for p in sorted(root.rglob("*")) if p.is_file()) if all_files else iter_model_files(root)
    else:
        files = [root]
    for f in files:
        reports.append(scan_file(f))
    return reports
