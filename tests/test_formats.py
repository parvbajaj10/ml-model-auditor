from pathlib import Path

from ml_model_auditor import formats

from .conftest import (
    benign_pickle,
    keras_with_lambda,
    keras_without_lambda,
    numpy_numeric_npy,
    numpy_object_npy,
    safetensors_bytes,
    torch_zip,
)


def test_safetensors_recognized_as_safe():
    r = formats.detect(Path("m.safetensors"), safetensors_bytes())
    assert r.format == "safetensors" and r.safe_format and not r.pickles


def test_pytorch_zip_yields_pickle():
    r = formats.detect(Path("m.pt"), torch_zip(benign_pickle()))
    assert r.format == "pytorch" and len(r.pickles) == 1
    assert r.pickles[0].member.endswith("data.pkl")


def test_numpy_object_array_flagged_numeric_safe():
    assert formats.detect(Path("o.npy"), numpy_object_npy()).pickles
    r = formats.detect(Path("n.npy"), numpy_numeric_npy())
    assert r.safe_format and not r.pickles


def test_keras_lambda_detection():
    assert formats.detect(Path("a.keras"), keras_with_lambda()).keras_lambda is True
    assert formats.detect(Path("b.keras"), keras_without_lambda()).keras_lambda is False


def test_bare_pickle_detected_by_content(tmp_path):
    r = formats.detect(Path("weights.bin"), benign_pickle())
    assert r.pickles  # .bin that is actually a bare pickle
