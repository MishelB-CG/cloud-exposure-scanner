"""Runs a provider's modules under the selected modes."""
from __future__ import annotations

import time

from .context import Context, ModuleAbort
from .control import SkipModule
from .module import Provider


def select(provider: Provider, tiers: frozenset, only: list[str], skip: list[str]) -> list:
    def matches(cls, names):
        return cls.name in names or cls.name.split(".", 1)[1] in names

    known = {c.name for c in provider.modules} | {c.name.split(".", 1)[1] for c in provider.modules}
    unknown = [n for n in only + skip if n not in known]
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)} (see 'ces modules')")
    return [c for c in provider.modules
            if c.tiers & tiers and (not only or matches(c, only)) and not matches(c, skip)]


def run(ctx: Context, modules: list) -> None:
    control = ctx.control
    control.planned = [cls.name for cls in modules]
    for cls in modules:
        ctx.module = cls.name
        if cls.name in control.disabled:
            ctx.note("not run: deselected")
            continue
        control.begin(cls.name)
        ctx.debug(f"{cls.name}: {cls.description}")
        started = time.monotonic()
        try:
            cls().run(ctx)
        except SkipModule:
            control.skipped.add(cls.name)
            ctx.note("skipped at your request: only partly checked", important=True)
        except KeyboardInterrupt:
            ctx.note("interrupted; rerun with --resume to continue", important=True)
            raise
        except ModuleAbort as exc:
            ctx.note(f"not checked: {exc}", important=True)
        except Exception as exc:  # one broken module must not lose the others' results
            ctx.note(f"failed: {type(exc).__name__}: {exc}", important=True)
        ctx.debug(f"{cls.name} took {time.monotonic() - started:.1f}s")
        control.end()
    ctx.module = ""
