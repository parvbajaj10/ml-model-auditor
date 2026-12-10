"""Craft model files for the scanner to analyze.

The malicious pickles here are built with ``pickletools`` opcodes / crafted
``__reduce__`` objects but are NEVER unpickled. The scanner only disassembles them.
"""

from __future__ import annotations

import io
import json
import pickle
import struct
import zipfile

import numpy as np
import pytest


class _RunsOsSystem:
    """__reduce__ returns (os.system, (cmd,)) - the canonical malicious pickle.

    Pickling it only records the reduce; nothing runs. We never unpickle it.
    """

    def __reduce__(self):
        import os
        return (os.system, ("echo pwned",))


class _RunsEval:
    def __reduce__(self):
        return (eval, ("__import__('os').getcwd()",))


def malicious_os_pickle() -> bytes:
    return pickle.dumps(_RunsOsSystem())


def malicious_eval_pickle() -> bytes:
    return pickle.dumps(_RunsEval())


def benign_pickle() -> bytes:
    return pickle.dumps({"weights": [1, 2, 3], "name": "linear", "bias": 0.5})


def torch_zip(pickle_bytes: bytes, member: str = "archive/data.pkl") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(member, pickle_bytes)
        zf.writestr("archive/version", "3")
    return buf.getvalue()


def safetensors_bytes() -> bytes:
    header = json.dumps({"__metadata__": {"format": "pt"},
                         "weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}})
    hb = header.encode("utf-8")
    return struct.pack("<Q", len(hb)) + hb + b"\x00" * 16


def numpy_object_npy() -> bytes:
    buf = io.BytesIO()
    np.save(buf, np.array([{"a": 1}, {"b": 2}], dtype=object), allow_pickle=True)
    return buf.getvalue()


def numpy_numeric_npy() -> bytes:
    buf = io.BytesIO()
    np.save(buf, np.arange(16, dtype=np.float32))
    return buf.getvalue()


def keras_with_lambda() -> bytes:
    config = {"class_name": "Sequential", "config": {"layers": [
        {"class_name": "Lambda", "config": {"function": "..."}}]}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("config.json", json.dumps(config))
        zf.writestr("metadata.json", "{}")
    return buf.getvalue()


def keras_without_lambda() -> bytes:
    config = {"class_name": "Sequential", "config": {"layers": [
        {"class_name": "Dense", "config": {"units": 10}}]}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("config.json", json.dumps(config))
    return buf.getvalue()


@pytest.fixture
def models(tmp_path):
    """Write one of every fixture into tmp_path and return the directory."""
    (tmp_path / "evil.pkl").write_bytes(malicious_os_pickle())
    (tmp_path / "evil_eval.pickle").write_bytes(malicious_eval_pickle())
    (tmp_path / "evil.pt").write_bytes(torch_zip(malicious_os_pickle()))
    (tmp_path / "clean.pkl").write_bytes(benign_pickle())
    (tmp_path / "clean.pt").write_bytes(torch_zip(benign_pickle()))
    (tmp_path / "model.safetensors").write_bytes(safetensors_bytes())
    (tmp_path / "obj.npy").write_bytes(numpy_object_npy())
    (tmp_path / "nums.npy").write_bytes(numpy_numeric_npy())
    (tmp_path / "lambda.keras").write_bytes(keras_with_lambda())
    (tmp_path / "plain.keras").write_bytes(keras_without_lambda())
    return tmp_path
