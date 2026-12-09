"""config.py -- tiny config loader: YAML file -> nested dict, with a
couple of convenience accessors. Deliberately minimal; swap for
pydantic-settings or similar if the config surface grows."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_config(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    with open(path, "r") as f:
        return yaml.safe_load(f) or {}


def resolve_path(base_dir: str | Path, maybe_relative: str) -> str:
    """Resolve a config-file path relative to ``base_dir`` (the repo
    root) unless it is already absolute."""
    p = Path(maybe_relative)
    if p.is_absolute():
        return str(p)
    return str(Path(base_dir) / p)
