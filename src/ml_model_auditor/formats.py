"""Detect model file formats and extract the pickle streams hidden inside them.

Many ML serialization formats are pickle in a trench coat:

* ``.pkl`` / ``.pickle`` / ``.joblib`` - raw (possibly compressed) pickle
* ``.pt`` / ``.pth`` / ``.bin`` / ``.ckpt`` - PyTorch: a ZIP archive with ``*/data.pkl``
  on modern torch, or a bare pickle on legacy torch
* ``.npy`` / ``.npz`` - NumPy: only carries a pickle when saved with ``allow_pickle=True``
  (object arrays); the header's ``descr`` is ``|O``
* ``.safetensors`` - a safe, code-free tensor format; we parse the header to confirm it
* ``.gguf`` - llama.cpp format, no executable payload
* ``.h5`` / ``.keras`` - Keras: ``Lambda`` layers embed arbitrary Python (marshalled)
"""

from __future__ import annotations

import gzip
import json
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

PICKLE_PROTO0_HINTS = (b"(c", b"c__", b"\x80")  # weak, used only as a last resort

MAGIC_ZIP = b"PK\x03\x04"
MAGIC_HDF5 = b"\x89HDF\r\n\x1a\n"
MAGIC_NPY = b"\x93NUMPY"
MAGIC_GGUF = b"GGUF"
PICKLE_OPCODES_START = {0x80, ord("("), ord("c"), ord("]"), ord("}"), ord(")")}


@dataclass
class ExtractedPickle:
    member: str
    data: bytes


@dataclass
class FormatResult:
    format: str
    pickles: list[ExtractedPickle] = field(default_factory=list)
    safe_format: bool = False          # a format that by design carries no code
    keras_lambda: bool = False
    note: str = ""
    error: str | None = None


def _maybe_decompress(data: bytes) -> bytes:
    if data[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(data)
        except OSError:
            return data
    if data[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
        try:
            return zlib.decompress(data)
        except zlib.error:
            return data
    return data


def _looks_like_pickle(data: bytes) -> bool:
    if not data:
        return False
    return data[0] in PICKLE_OPCODES_START


def _zip_pickles(data: bytes) -> list[ExtractedPickle]:
    out: list[ExtractedPickle] = []
    with zipfile.ZipFile(__import__("io").BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > 256 * 1024 * 1024:
                continue
            name = info.filename.lower()
            if name.endswith((".pkl", ".pickle")) or name.rsplit("/", 1)[-1] == "data.pkl":
                out.append(ExtractedPickle(info.filename, zf.read(info)))
    return out


def _keras_has_lambda(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(__import__("io").BytesIO(data)) as zf:
            for cfg_name in ("config.json", "model.json"):
                if cfg_name in zf.namelist():
                    text = zf.read(cfg_name).decode("utf-8", "replace")
                    return '"class_name": "Lambda"' in text or '"Lambda"' in text
    except zipfile.BadZipFile:
        pass
    return False


def _npy_has_object_array(data: bytes) -> bool:
    # .npy header: magic(6) ver(2) hlen(2 or 4) then an ASCII dict with 'descr'
    if data[:6] != MAGIC_NPY:
        return False
    major = data[6]
    if major == 1:
        hlen = struct.unpack("<H", data[8:10])[0]
        header = data[10:10 + hlen]
    else:
        hlen = struct.unpack("<I", data[8:12])[0]
        header = data[12:12 + hlen]
    text = header.decode("latin1", "replace")
    return "'descr': '|O'" in text or '"descr": "|O"' in text or "|O" in text


def _is_safetensors(data: bytes) -> bool:
    if len(data) < 8:
        return False
    n = struct.unpack("<Q", data[:8])[0]
    if n <= 0 or n + 8 > len(data) or n > 100 * 1024 * 1024:
        return False
    try:
        header = json.loads(data[8:8 + n].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict)


def detect(path: Path, data: bytes) -> FormatResult:
    suffix = path.suffix.lower()
    head = data[:8]

    try:
        if suffix == ".safetensors" or _is_safetensors(data):
            return FormatResult("safetensors", safe_format=True,
                                note="code-free tensor format")
        if head[:4] == MAGIC_GGUF:
            return FormatResult("gguf", safe_format=True, note="llama.cpp format, no code payload")
        if head[:8] == MAGIC_HDF5 or suffix == ".h5":
            # Legacy HDF5 Keras: Lambda layers are stored in the model_config attribute,
            # which we cannot read without h5py; flag by extension for manual review.
            return FormatResult("keras-h5", note="HDF5 Keras: inspect for Lambda layers")
        if head[:4] == MAGIC_ZIP:
            if suffix == ".keras" or _keras_has_lambda(data):
                return FormatResult("keras", keras_lambda=_keras_has_lambda(data),
                                    note="Keras v3 archive")
            pickles = _zip_pickles(data)
            fmt = "pytorch" if suffix in (".pt", ".pth", ".bin", ".ckpt") else "zip-archive"
            return FormatResult(fmt, pickles=pickles,
                                note=f"{len(pickles)} pickle stream(s) in archive")
        if head[:6] == MAGIC_NPY:
            if _npy_has_object_array(data):
                return FormatResult("numpy-npy", pickles=[ExtractedPickle("array", data)],
                                    note="object array embeds pickle")
            return FormatResult("numpy-npy", safe_format=True, note="numeric array, no pickle")
        # Fall back: treat as (possibly compressed) raw pickle
        raw = _maybe_decompress(data)
        if _looks_like_pickle(raw):
            fmt = "joblib" if suffix == ".joblib" else "pickle"
            return FormatResult(fmt, pickles=[ExtractedPickle("<file>", raw)])
    except zipfile.BadZipFile as exc:
        return FormatResult("unknown", error=f"bad archive: {exc}")
    except Exception as exc:  # noqa: BLE001 - never let one file abort a directory scan
        return FormatResult("unknown", error=f"{type(exc).__name__}: {exc}")

    return FormatResult("unknown", note="unrecognized; not a known model format")
