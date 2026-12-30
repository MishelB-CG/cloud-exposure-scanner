"""Run modes selected with -m. Several modes combine into the union of their tiers."""
from __future__ import annotations

from .models import Tier

MODES: dict[str, tuple[frozenset, str]] = {
    "all": (frozenset(Tier), "every check (default)"),
    "quiet": (frozenset({Tier.QUIET}), "only checks the target should not see"),
    "standard": (frozenset({Tier.QUIET, Tier.VISIBLE}), "quiet plus checks that may be logged by the target"),
    "visible": (frozenset({Tier.VISIBLE}), "only checks that may be logged by the target"),
    "intrusive": (frozenset({Tier.INTRUSIVE}), "only checks that reveal the operator or have side effects"),
    "thirdparty": (frozenset({Tier.THIRDPARTY}), "only lookups in outside services"),
}


def resolve(values: list[str] | None) -> frozenset:
    names = [n.strip().lower() for v in (values or []) for n in v.split(",") if n.strip()]
    tiers: set = set()
    for name in names or ["all"]:
        if name not in MODES:
            raise ValueError(f"unknown mode '{name}' (choose from: {', '.join(MODES)})")
        tiers |= MODES[name][0]
    return frozenset(tiers)


def help_text() -> str:
    return "; ".join(f"{name}: {desc}" for name, (_, desc) in MODES.items())
