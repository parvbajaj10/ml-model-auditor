"""Build sample model files for the scanner to analyze.

The malicious pickle here returns ``(os.system, ...)`` from ``__reduce__`` -- the
canonical attack -- but it is NEVER unpickled; ``ml-model-auditor`` only disassembles it.
Run this, then: ``ml-model-auditor examples/``. The generated model files are gitignored;
only this script and a sample report are committed.
"""
from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path

import pickle


class _RunsOsSystem:
    def __reduce__(self):
        import os
        return (os.system, ("echo pwned",))


def torch_zip(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", payload)
        zf.writestr("archive/version", "3")
    return buf.getvalue()


def safetensors() -> bytes:
    header = json.dumps({"weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}).encode()
    return struct.pack("<Q", len(header)) + header + b"\x00" * 16


def keras_lambda() -> bytes:
    cfg = {"class_name": "Sequential", "config": {"layers": [{"class_name": "Lambda", "config": {}}]}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("config.json", json.dumps(cfg))
    return buf.getvalue()


def main() -> None:
    d = Path(__file__).resolve().parent
    (d / "malicious_sentiment.pt").write_bytes(torch_zip(pickle.dumps(_RunsOsSystem())))
    (d / "clean_scaler.pkl").write_bytes(pickle.dumps({"weights": [1, 2, 3], "name": "linear"}))
    (d / "encoder.safetensors").write_bytes(safetensors())
    (d / "lambda_model.keras").write_bytes(keras_lambda())
    print("wrote 4 sample model files to", d)


if __name__ == "__main__":
    main()
