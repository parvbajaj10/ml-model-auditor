"""Analyze pickle streams by disassembling opcodes. The pickle is never executed.

A pickle is a tiny stack program. The only opcodes that can run arbitrary code are the
ones that resolve a global name and then call it: ``GLOBAL`` / ``STACK_GLOBAL`` push a
callable identified by (module, name), and ``REDUCE`` / ``INST`` / ``OBJ`` / ``NEWOBJ`` /
``NEWOBJ_EX`` / ``BUILD`` invoke a callable or object hook. By walking the opcode stream
with :func:`pickletools.genops` we see every global a pickle references and whether it
ever calls one, without unpickling anything.
"""

from __future__ import annotations

import io
import pickletools
from dataclasses import dataclass, field

# Top-level modules that give code execution or strong side effects when a callable
# from them is invoked inside a pickle.
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "shutil", "socket", "pty", "platform",
    "importlib", "runpy", "ctypes", "multiprocessing", "asyncio", "signal", "code",
    "pip", "requests", "urllib", "urllib2", "httpx", "smtplib", "ftplib", "telnetlib",
    "commands", "popen2", "webbrowser", "pdb", "bdb", "timeit",
}
# Specific builtins that execute code or reach the import/attribute machinery.
DANGEROUS_BUILTINS = {
    "eval", "exec", "execfile", "compile", "open", "__import__", "breakpoint", "input",
}
# Reachability helpers: not RCE alone, but the usual first hop of a gadget chain.
GADGET_BUILTINS = {"getattr", "setattr", "delattr", "globals", "locals", "vars", "memoryview"}
# Common in legitimate models; report only as low/medium context.
SUSPICT_GLOBALS = {
    ("functools", "partial"), ("operator", "attrgetter"), ("operator", "methodcaller"),
    ("operator", "itemgetter"),
}
CALL_OPCODES = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX"}
BUILTIN_MODULES = {"builtins", "__builtin__"}


@dataclass
class PickleAnalysis:
    globals_seen: list[tuple[str, str]] = field(default_factory=list)
    dangerous: list[tuple[str, str, str]] = field(default_factory=list)  # module, name, reason
    gadget: list[tuple[str, str]] = field(default_factory=list)
    suspicious: list[tuple[str, str]] = field(default_factory=list)
    has_call: bool = False
    opcode_count: int = 0
    truncated: bool = False
    parse_error: str | None = None


def classify_global(module: str, name: str) -> tuple[str, str] | None:
    """Return (level, reason) where level is 'dangerous' or 'gadget', else None."""
    top = module.split(".")[0]
    if top in DANGEROUS_MODULES:
        return "dangerous", f"callable from the {top} module"
    if module in BUILTIN_MODULES:
        if name in DANGEROUS_BUILTINS:
            return "dangerous", f"{module}.{name} executes code"
        if name in GADGET_BUILTINS:
            return "gadget", f"{module}.{name} is a common gadget primitive"
    return None


def _split_global_arg(arg: object) -> tuple[str, str]:
    text = arg if isinstance(arg, str) else str(arg)
    parts = text.replace("\n", " ").split()
    if len(parts) >= 2:
        return parts[0], parts[1]
    return (parts[0] if parts else "?", "?")


def analyze(data: bytes, max_ops: int = 1_000_000) -> PickleAnalysis:
    result = PickleAnalysis()
    str_stack: list[str] = []  # recent string literals, for STACK_GLOBAL operands

    def record(module: str, name: str) -> None:
        result.globals_seen.append((module, name))
        verdict = classify_global(module, name)
        if verdict and verdict[0] == "dangerous":
            result.dangerous.append((module, name, verdict[1]))
        elif verdict and verdict[0] == "gadget":
            result.gadget.append((module, name))
        elif (module, name) in SUSPICT_GLOBALS:
            result.suspicious.append((module, name))

    try:
        for opcode, arg, _pos in pickletools.genops(io.BytesIO(data)):
            result.opcode_count += 1
            if result.opcode_count > max_ops:
                result.truncated = True
                break
            op = opcode.name
            if op in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
                      "SHORT_BINSTRING", "BINSTRING", "STRING"):
                if isinstance(arg, (str, bytes)):
                    str_stack.append(arg.decode("utf-8", "replace") if isinstance(arg, bytes) else arg)
                    if len(str_stack) > 4:
                        str_stack.pop(0)
            elif op == "GLOBAL":
                record(*_split_global_arg(arg))
            elif op == "STACK_GLOBAL":
                if len(str_stack) >= 2:
                    record(str_stack[-2], str_stack[-1])
                else:
                    record("?", "?")
            elif op in CALL_OPCODES:
                result.has_call = True
    except Exception as exc:  # malformed or truncated pickle
        result.parse_error = f"{type(exc).__name__}: {exc}"

    return result
