# Changelog

## 0.1.0

First release.

- Static pickle-opcode analysis (never executes the file) flagging code-execution globals.
- Format unwrapping for PyTorch (zip + legacy), pickle, joblib, NumPy object arrays, Keras v3
  Lambda layers and HDF5; safetensors and GGUF recognized as safe.
- Text, JSON and SARIF 2.1.0 output; directory scanning; configurable `--fail-on` gate.
