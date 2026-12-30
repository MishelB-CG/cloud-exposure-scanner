"""Optional scope file. When given, every target identifier must be listed in it.

    targets:
      - "123456789012"
      - example.com
"""
from __future__ import annotations

import yaml


def load(path: str) -> set:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return {str(t).strip().lower() for t in data.get("targets", [])}


def check(path: str, targets: dict) -> None:
    allowed = load(path)
    values = [str(v).lower() for value in targets.values()
              for v in (value if isinstance(value, list) else [value]) if v]
    outside = [v for v in values if v not in allowed]
    if outside:
        raise ValueError(f"not in scope file {path}: {', '.join(outside)}")
