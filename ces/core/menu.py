"""The menu shown when 's' is pressed during a scan."""
from __future__ import annotations

import time

from . import prompt
from .context import Context
from .progress import duration

ACTIONS = ("Resume", "Create checkpoint and exit", "Skip current module", "Select modules", "Exit")
RESUME, CHECKPOINT, SKIP, SELECT, EXIT = range(5)


def status(ctx: Context, started: float) -> str:
    control, task = ctx.control, ctx.console.current()
    lines = [f"--- status after {duration(time.monotonic() - started)} ---"]
    if control.active:
        progress = f": {task.done}/{task.total} ({100 * task.done // max(task.total, 1)}%), {task.errors} errors" \
            if task else ""
        lines.append(f"module  {control.active}{progress}")
    done = len(control.finished & set(control.planned))
    lines.append(f"modules {done} of {len(control.planned)} finished")
    found = ctx.store.findings()
    lines.append(f"found   {len(found)}, {sum(f.access == 'public' for f in found)} public")
    return "\n".join(lines)


def module_choices(control) -> tuple[list[str], set[int], set[int]]:
    """(labels, checked, locked) for the module check list."""
    labels, checked, locked = [], set(), set()
    for i, name in enumerate(control.planned):
        label = name
        if name == control.active:
            label, _ = f"{name}  ACTIVE", locked.add(i)
        elif name in control.finished:
            label, _ = f"{name}  {'skipped' if name in control.skipped else 'done'}", locked.add(i)
        labels.append(label)
        if name not in control.disabled:
            checked.add(i)
    return labels, checked, locked


def show(ctx: Context, started: float, select=prompt.select, multiselect=prompt.multiselect) -> None:
    """Pauses the scan until the user picks what to do. Requests already sent still complete."""
    control = ctx.control
    control.pause()
    ctx.console.hold()
    try:
        print("\n" + status(ctx, started), file=ctx.console.stream, flush=True)
        while True:
            choice = select("Paused.", list(ACTIONS), default=RESUME, stream=ctx.console.stream)
            if choice != SELECT:
                break
            labels, checked, locked = module_choices(control)
            kept = multiselect("Modules to run:", labels, checked, locked, stream=ctx.console.stream)
            control.disabled = {name for i, name in enumerate(control.planned) if i not in kept and i not in locked}
        if choice == SKIP:
            control.skip()
        elif choice in (CHECKPOINT, EXIT):
            control.stop(checkpoint=choice == CHECKPOINT)
    except (KeyboardInterrupt, EOFError):
        control.stop()
    finally:
        ctx.console.release()
        control.resume()
