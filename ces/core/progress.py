"""Terminal output: log lines, with a live progress line kept underneath them.

    | [aws.s3] [########------------]  41%  2600/6340  3 found  0 errors  2m10s, ~3m05s left

The live line is drawn only on a terminal. Redirected to a file, progress is an occasional
plain line instead. ASCII only, so any Windows code page can print it.
"""
from __future__ import annotations

import os
import shutil
import sys
import threading
import time

SPINNER = "|/-\\"
BAR = 20

STYLES = {"red": "1;31", "yellow": "33", "green": "32", "cyan": "36", "bold": "1", "dim": "2"}
ACCESS_STYLE = {"public": "red", "authenticated": "yellow", "private": "green", "exists": "green"}
ATTRIBUTION_STYLE = {"confirmed": "green", "probable": "cyan", "unverified": "dim"}


def printable(text) -> str:
    """Resource names come from outside: never let them send control codes to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def enable_ansi(stream) -> bool:
    """Whether this stream can show colors. Honours NO_COLOR."""
    if os.environ.get("NO_COLOR") or not stream.isatty():
        return False
    if os.name != "nt":
        return os.environ.get("TERM") != "dumb"
    try:  # classic Windows consoles need escape sequences switched on
        import ctypes
        import msvcrt

        kernel32 = ctypes.windll.kernel32
        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(ctypes.c_void_p(handle), ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(ctypes.c_void_p(handle), mode.value | 0x0004))
    except (OSError, ValueError, AttributeError):
        return False


def duration(seconds: float) -> str:
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h{minutes:02}m"
    return f"{minutes}m{secs:02}s" if minutes else f"{secs}s"


class Console:
    def __init__(self, stream=None, live: bool | None = None, interval: float = 0.2, color: bool | None = None,
                 verbose: bool = False):
        self.stream = stream or sys.stderr
        self.live = self.stream.isatty() if live is None else live
        self.color = enable_ansi(self.stream) if color is None else color
        self.verbose = verbose
        self.interval = interval
        self._lock = threading.RLock()
        self._task: Task | None = None
        self._drawn = 0
        self._held: list[str] | None = None  # output kept back while a menu is open
        self._wait_until = 0.0
        self._announced: set[str] = set()

    def hold(self) -> None:
        with self._lock:
            self._erase()
            self._held = []

    def release(self) -> None:
        with self._lock:
            held, self._held = self._held or [], None
            for message in held:
                print(message, file=self.stream, flush=True)
            self._draw()

    def waiting(self, reason: str, seconds: float) -> None:
        """A pause every worker is sitting out: shown in the progress line, not as a line per worker.

        Without a progress line to show it in, it is printed once per reason.
        """
        with self._lock:
            self._wait_until = max(self._wait_until, time.monotonic() + seconds)
            self._reason = reason
            if self.live and self._task:
                self._draw()
                return
            if reason in self._announced:
                return
            self._announced.add(reason)
        self.log(self.paint(f"[!] {reason}; pausing between retries", "yellow"))

    def _pause_text(self) -> str:
        left = self._wait_until - time.monotonic()
        return f"{self._reason}, retrying in {int(left) + 1}s" if left > 0 else ""

    def current(self) -> "Task | None":
        return self._task

    def paint(self, text: str, style: str) -> str:
        return f"\033[{STYLES[style]}m{text}\033[0m" if self.color else text

    def finding(self, finding) -> str:
        """One result line: what is exposed, how sure we are, what it is."""
        region = f" ({printable(finding.region)})" if finding.region else ""
        return " ".join([
            self.paint("[+]", "green"),
            self.paint(f"{finding.access.upper():13}", ACCESS_STYLE.get(finding.access, "bold")),
            self.paint(f"{finding.attribution:10}", ATTRIBUTION_STYLE.get(finding.attribution, "dim")),
            f"{finding.service:18}",
            self.paint(printable(finding.resource), "bold") + region,
        ])

    def log(self, message: str) -> None:
        with self._lock:
            if self._held is not None:
                self._held.append(message)
                return
            self._erase()
            print(message, file=self.stream, flush=True)
            self._draw()

    def task(self, label: str, total: int) -> "Task":
        return Task(self, label, total)

    def found(self) -> None:
        with self._lock:
            if self._task:
                self._task.found += 1

    def _erase(self) -> None:
        if self._drawn:
            self.stream.write("\r" + " " * self._drawn + "\r")
            self._drawn = 0

    def _draw(self) -> None:
        if not (self.live and self._task) or self._held is not None:
            return
        # one column short of the width: a full line would wrap and could not be erased
        line, pause = self._task.line(), self._pause_text()
        if pause:  # right after the label, where a narrow window will not cut it off
            label = f"[{self._task.label}]"
            line = line.replace(label, f"{label} {pause}", 1)
        line = line[: shutil.get_terminal_size().columns - 1]
        self._erase()
        self.stream.write(line.replace(pause, self.paint(pause, "yellow"), 1) if pause else line)
        self.stream.flush()
        self._drawn = len(line)


class Task:
    """Progress of one batch of work. Use as a context manager and call advance() per item."""

    def __init__(self, console: Console, label: str, total: int):
        self.console, self.label, self.total = console, label, total
        self.done = self.found = self.errors = 0
        self.started = time.monotonic()
        self._tick = 0
        self._step = max(total // 10, 500)  # plain-output interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "Task":
        with self.console._lock:
            self.console._task = self
            self.console._draw()
        if self.console.live:
            # redraw on a timer so the line keeps moving during slow calls
            self._thread = threading.Thread(target=self._animate, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, kind, value, traceback) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join()
        with self.console._lock:
            self.console._erase()
            self.console._task = None
            if self.console.live and self.console.verbose and kind is None:
                print(f"    {self.label}: {self.done}/{self.total} done in {duration(time.monotonic() - self.started)}, "
                      f"{self.found} found, {self.errors} errors", file=self.console.stream, flush=True)

    def advance(self, error: bool = False) -> None:
        with self.console._lock:
            self.done += 1
            self.errors += error
            if not self.console.live and self.done % self._step == 0 and self.done < self.total:
                self.console.log(f"    {self.label}: {self.done}/{self.total}")

    def line(self) -> str:
        fraction = self.done / self.total if self.total else 1.0
        filled = int(BAR * fraction)
        elapsed = time.monotonic() - self.started
        left = f", ~{duration(elapsed / self.done * (self.total - self.done))} left" if self.done and elapsed > 2 else ""
        return (f"{SPINNER[self._tick % len(SPINNER)]} [{self.label}] [{'#' * filled}{'-' * (BAR - filled)}] "
                f"{int(100 * fraction):3}%  {self.done}/{self.total}  {self.found} found  {self.errors} errors  "
                f"{duration(elapsed)}{left}")

    def _animate(self) -> None:
        while not self._stop.wait(self.console.interval):
            with self.console._lock:
                self._tick += 1
                self.console._draw()
