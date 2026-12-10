# ml-model-auditor

[![CI](https://github.com/parvbajaj10/ml-model-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/parvbajaj10/ml-model-auditor/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Scan machine-learning model files for code that runs the moment you load them.** Many model
formats are pickle underneath, and loading a pickle executes whatever its author put in it.
ml-model-auditor disassembles model files statically, reports the ones that would run code, and
**never loads or executes them**. No third-party runtime dependencies.

```text
$ ml-model-auditor ./models

DANGEROUS  models/sentiment_model.pt  [pytorch]
           CRITICAL: pickle references a dangerous global: posix.system (archive/data.pkl)
             callable from the posix module
SAFE       models/encoder.safetensors  [safetensors]
SAFE       models/scaler.pkl  [pickle]

Summary: 1 dangerous, 0 suspicious, 2 safe, 0 error
```

## Why

Downloading a model from a hub, a bucket, a teammate or a CI artifact and calling
`torch.load(...)`, `pickle.load(...)`, `joblib.load(...)` or `np.load(..., allow_pickle=True)`
runs arbitrary code if the file is malicious. The canonical payload is a one-line `__reduce__`
that returns `(os.system, ("...",))`. This is CWE-502 (deserialization of untrusted data) and
maps to the OWASP LLM Top 10 **LLM03: Supply Chain** and **LLM04: Data and Model Poisoning**,
and to MITRE ATLAS *User Execution: Unsafe ML Artifacts*.

The safe answer is to prefer [safetensors](https://github.com/huggingface/safetensors), but
real pipelines still receive pickle-based models. This tool tells you which ones are dangerous
before anything loads them, in a pre-commit hook, in CI, or on an ingest boundary.

## How it works

A pickle is a small stack program. The only way it runs code is to resolve a global by
`(module, name)` (`GLOBAL` / `STACK_GLOBAL`) and then call it (`REDUCE` / `INST` / `OBJ` /
`NEWOBJ` / `BUILD`). The auditor walks the opcode stream with Python's `pickletools.genops` and
records every global and every call, **without unpickling**. A reference to `os`, `subprocess`,
`builtins.eval`, `ctypes`, `socket` (and the like) that is called is a critical finding.

It unwraps the formats that hide pickles:

| Format | What the auditor does |
|---|---|
| `.pkl` `.pickle` `.joblib` | Disassemble directly (gzip/zlib auto-decompressed) |
| `.pt` `.pth` `.bin` `.ckpt` (PyTorch) | Open the ZIP, find `*/data.pkl`, disassemble each; also handles legacy bare-pickle files |
| `.npy` `.npz` (NumPy) | Flag object arrays saved with `allow_pickle=True`; numeric arrays are safe |
| `.keras` (Keras v3) | Parse `config.json`; flag `Lambda` layers (they store executable code) |
| `.h5` (HDF5 Keras) | Flag for review (Lambda layers need h5py to read) |
| `.safetensors` | Parse and validate the header; reported **safe** (format carries no code) |
| `.gguf` | Reported **safe** (llama.cpp format, no code payload) |

Verdicts: **dangerous** (a finding at high/critical), **suspicious** (low/medium), **safe**,
**error**.

## Install

```bash
pipx install git+https://github.com/parvbajaj10/ml-model-auditor
```

Python 3.10+, standard library only. NumPy is used in the test suite but not at runtime.

## Usage

```bash
ml-model-auditor model.pt                       # one file
ml-model-auditor ./models ./downloads           # directories (recursive)
ml-model-auditor ./models --all-files           # don't filter by extension
ml-model-auditor ./models -f json -o report.json
ml-model-auditor ./models -f sarif -o models.sarif
ml-model-auditor ./models --fail-on medium      # stricter CI gate
```

Exit codes: `0` nothing at/above `--fail-on` (default `high`), `1` findings, `2` usage error.

### In CI (block malicious models on ingest)

```yaml
- run: pipx run --spec git+https://github.com/parvbajaj10/ml-model-auditor@v0.1.0 ml-model-auditor ./models -f sarif -o models.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
  with:
    sarif_file: models.sarif
```

### Pre-commit

```yaml
- repo: local
  hooks:
    - id: ml-model-auditor
      name: ml-model-auditor
      entry: ml-model-auditor --fail-on high
      language: system
      files: '\.(pkl|pickle|pt|pth|bin|ckpt|npy|joblib|keras|h5)$'
```

## Example output

Run [examples/make_samples.py](examples/make_samples.py) to build four sample model files (a malicious PyTorch pickle, a clean pickle, a safetensors file and a Keras Lambda model), then `ml-model-auditor examples/`. A committed [examples/sample-report.json](examples/sample-report.json) shows the result (the malicious pickle is flagged by disassembly, never loaded).

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| `unsafe-global` | critical | Pickle references a code-execution global (os, subprocess, builtins.eval, ctypes, socket, ...) |
| `keras-lambda-layer` | high | Keras `Lambda` layer stores code that runs on load |
| `gadget-primitive` | medium | References `getattr`/`setattr`-style gadget primitives |
| `reduce-call` | low | Calls a global via `__reduce__`/`__setstate__` (normal for many models; confirm the callables) |
| `suspicious-global` | low | References a callable sometimes abused in gadget chains |
| `keras-h5-review` | low | HDF5 Keras: needs h5py to inspect for Lambda layers |
| `safe-format` | info | safetensors / gguf / numeric npy: no code payload |

## Honest limitations

- A clean verdict means none of these known-bad patterns were found, not that the model is
  trustworthy. Prefer safetensors and provenance you trust.
- Detection is on the pickle **opcode graph**, so it reports the capability (a dangerous global
  that gets called), not a proof of intent. A legitimate custom class that genuinely needs
  `__reduce__` will show as `reduce-call` (low) unless it reaches a dangerous module.
- Encrypted or novel container formats it does not recognize are reported `unknown`, not
  unpacked.
- HDF5 Keras Lambda layers are flagged for review rather than parsed (no h5py dependency).

## Development

```bash
pip install -e ".[dev]"
pytest              # 19 tests; fixtures build real malicious pickles but never unpickle them
ruff check src tests
```

The test corpus crafts the actual attack (`__reduce__` returning `os.system`) and asserts the
auditor flags it **by disassembly** - the malicious pickles are never loaded.

## License

MIT. See [LICENSE](LICENSE). Report issues privately via GitHub security advisories.
