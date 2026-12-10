from ml_model_auditor import pickle_scan

from .conftest import benign_pickle, malicious_eval_pickle, malicious_os_pickle


def test_detects_os_system():
    a = pickle_scan.analyze(malicious_os_pickle())
    assert a.has_call
    # os.system pickles as posix.system on unix, nt.system on windows
    assert any(m in ("os", "posix", "nt") and n == "system" for m, n, _r in a.dangerous)


def test_detects_eval():
    a = pickle_scan.analyze(malicious_eval_pickle())
    mods = {(m, n) for m, n, _ in a.dangerous}
    assert ("builtins", "eval") in mods or ("__builtin__", "eval") in mods


def test_benign_pickle_has_no_dangerous_globals():
    a = pickle_scan.analyze(benign_pickle())
    assert a.dangerous == [] and a.gadget == []


def test_classify_global():
    assert pickle_scan.classify_global("subprocess", "Popen")[0] == "dangerous"
    assert pickle_scan.classify_global("os.path", "join")[0] == "dangerous"  # top module os
    assert pickle_scan.classify_global("builtins", "eval")[0] == "dangerous"
    assert pickle_scan.classify_global("builtins", "getattr")[0] == "gadget"
    assert pickle_scan.classify_global("collections", "OrderedDict") is None


def test_truncated_pickle_sets_parse_error():
    a = pickle_scan.analyze(malicious_os_pickle()[:5])
    assert a.parse_error is not None
