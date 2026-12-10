from pathlib import Path

from ml_model_auditor.findings import Severity
from ml_model_auditor.scanner import scan_file, scan_path


def _by_name(reports):
    return {Path(r.path).name: r for r in reports}


def test_directory_scan_verdicts(models):
    reports = _by_name(scan_path(models))
    assert reports["evil.pkl"].verdict == "dangerous"
    assert reports["evil.pt"].verdict == "dangerous"
    assert reports["clean.pkl"].verdict == "safe"
    assert reports["clean.pt"].verdict == "safe"
    assert reports["model.safetensors"].verdict == "safe"
    assert reports["obj.npy"].verdict in ("suspicious", "safe")  # object array has a reduce
    assert reports["nums.npy"].verdict == "safe"
    assert reports["lambda.keras"].verdict == "dangerous"
    assert reports["plain.keras"].verdict == "safe"


def test_evil_pickle_rule_and_severity(models):
    r = scan_file(models / "evil.pkl")
    rules = {f.rule for f in r.findings}
    assert "unsafe-global" in rules
    assert r.severity == Severity.CRITICAL
    assert all("echo pwned" not in (f.detail or "") for f in r.findings)  # we don't eval it


def test_lambda_keras_high(models):
    r = scan_file(models / "lambda.keras")
    assert any(f.rule == "keras-lambda-layer" and f.severity == Severity.HIGH for f in r.findings)


def test_only_model_extensions_by_default(tmp_path):
    (tmp_path / "notes.txt").write_text("hello")
    (tmp_path / "m.pkl").write_bytes(b"\x80\x04N.")  # pickle of None
    names = {Path(r.path).name for r in scan_path(tmp_path)}
    assert "m.pkl" in names and "notes.txt" not in names
    names_all = {Path(r.path).name for r in scan_path(tmp_path, all_files=True)}
    assert "notes.txt" in names_all


def test_missing_file_is_an_error_report(tmp_path):
    r = scan_file(tmp_path / "nope.pkl")
    assert r.verdict == "error"
