"""A small arrow-key menu, with a numbered fallback."""
from __future__ import annotations

import os
import sys

from .progress import enable_ansi

UP, DOWN, ENTER = "up", "down", "enter"


def interactive() -> bool:
    """Whether there is a person at a terminal to ask."""
    try:
        return sys.stdin.isatty() and sys.stderr.isatty()
    except (AttributeError, ValueError):
        return False


def _key() -> str:
    """One key press, as UP, DOWN, ENTER or the character typed."""
    if os.name == "nt":
        import msvcrt

        char = msvcrt.getwch()
        if char in ("\x00", "\xe0"):
            return {"H": UP, "P": DOWN}.get(msvcrt.getwch(), "")
    else:
        import termios
        import tty

        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            char = os.read(fd, 1).decode(errors="replace")
            if char == "\x1b":
                return {"[A": UP, "[B": DOWN, "OA": UP, "OB": DOWN}.get(os.read(fd, 2).decode(errors="replace"), "")
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    if char == "\x03":
        raise KeyboardInterrupt
    if char in ("\r", "\n"):
        return ENTER
    return {"k": UP, "j": DOWN}.get(char, char)


def select(title: str, options: list[str], default: int = 0, key=None, stream=None, ansi: bool | None = None) -> int:
    """Index of the chosen option. Enter takes the highlighted one, which starts at `default`."""
    stream = stream or sys.stderr
    read = key or _key
    ansi = enable_ansi(stream) if ansi is None else ansi
    if not ansi:
        stream.write(f"{title}\n" + "".join(f"  {i}) {o}\n" for i, o in enumerate(options, 1)))
        while True:
            stream.write(f"Choice [{default + 1}]: ")
            stream.flush()
            answer = input().strip()
            if not answer:
                return default
            if answer.isdigit() and 1 <= int(answer) <= len(options):
                return int(answer) - 1

    def draw(current: int) -> None:
        for i, option in enumerate(options):
            line = f"\x1b[1;36m> {option}\x1b[0m" if i == current else f"  {option}"
            stream.write(f"\r\x1b[2K{line}\n")
        stream.flush()

    current = default
    stream.write(f"{title}  (arrows to move, Enter to choose)\n")
    draw(current)
    while True:
        pressed = read()
        if pressed == ENTER:
            return current
        if pressed in (UP, DOWN):
            current = (current + (1 if pressed == DOWN else -1)) % len(options)
        elif pressed.isdigit() and 1 <= int(pressed) <= len(options):
            current = int(pressed) - 1
        else:
            continue
        stream.write(f"\x1b[{len(options)}A")
        draw(current)


def multiselect(title: str, options: list[str], checked: set, locked: set = frozenset(), key=None, stream=None,
                ansi: bool | None = None) -> set:
    """Check boxes: Space toggles, Enter confirms. Locked rows cannot be changed. Returns checked indexes."""
    stream = stream or sys.stderr
    read = key or _key
    ansi = enable_ansi(stream) if ansi is None else ansi
    checked = set(checked)

    def row(i: int) -> str:
        return f"[{'x' if i in checked else ' '}] {options[i]}"

    def toggle(i: int) -> None:
        if i not in locked:
            checked.symmetric_difference_update({i})

    if not ansi:
        while True:
            stream.write(f"{title}\n" + "".join(f"  {i + 1}) {row(i)}\n" for i in range(len(options))))
            stream.write("Number to toggle, Enter to confirm: ")
            stream.flush()
            answer = input().strip()
            if not answer:
                return checked
            if answer.isdigit() and 1 <= int(answer) <= len(options):
                toggle(int(answer) - 1)

    def draw(current: int) -> None:
        for i in range(len(options)):
            line = f"\x1b[1;36m> {row(i)}\x1b[0m" if i == current else f"  {row(i)}"
            stream.write(f"\r\x1b[2K{line}\n")
        stream.flush()

    current = 0
    stream.write(f"{title}  (arrows to move, Space to toggle, Enter to confirm)\n")
    draw(current)
    while True:
        pressed = read()
        if pressed == ENTER:
            return checked
        if pressed in (UP, DOWN):
            current = (current + (1 if pressed == DOWN else -1)) % len(options)
        elif pressed == " ":
            toggle(current)
        else:
            continue
        stream.write(f"\x1b[{len(options)}A")
        draw(current)
