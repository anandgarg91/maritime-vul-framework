"""
code_parser.py -- "Code normalization" (paper Sec. 5).

Dynamically imports the implementation-under-test (a Python module
exposing ``parse_sentence(raw_line) -> dict | None`` and
``verify_checksum(raw_line) -> bool``) so the detector can both (a)
cite the exact source lines involved in a finding, via ``inspect``, and
(b) actually *run* the implementation against captured traffic -- the
dynamic analysis that distinguishes this from a text-only static
scanner.

Swapping in a different target (a decompiled binary's re-implemented
logic, a C parser wrapped via ctypes/cffi, etc.) only requires
providing the same two-function interface.
"""
from __future__ import annotations

import importlib.util
import inspect
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Callable


@dataclass
class CodeUnderTest:
    source_path: str
    module: ModuleType
    parse_sentence: Callable[[str], Any]
    verify_checksum: Callable[[str], bool]

    def cite(self, func_name: str) -> str:
        """Return a short 'file:line' citation for a function in the
        target module, used so every finding can point at the exact
        code location involved (paper Sec. 5, 'cited source')."""
        func = getattr(self.module, func_name, None)
        if func is None:
            return f"{self.source_path} (function '{func_name}' not found)"
        try:
            _, lineno = inspect.getsourcelines(func)
            return f"{self.source_path}:{lineno} (function '{func_name}')"
        except (OSError, TypeError):
            return f"{self.source_path} (function '{func_name}')"


def load_code(path: str | Path, module_name: str = "target_nmea_parser") -> CodeUnderTest:
    path = Path(path).resolve()
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load implementation module from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)

    for required in ("parse_sentence", "verify_checksum"):
        if not hasattr(module, required):
            raise AttributeError(
                f"Implementation module {path} must expose a '{required}' function"
            )

    return CodeUnderTest(
        source_path=str(path),
        module=module,
        parse_sentence=module.parse_sentence,
        verify_checksum=module.verify_checksum,
    )
