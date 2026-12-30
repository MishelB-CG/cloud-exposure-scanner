"""Watches for the status key while a scan runs, without blocking it."""
from __future__ import annotations

import os
import sys
import threading
import time
from contextlib import contextmanager


class Listener:
    """Calls on_status() in its own thread whenever 's' is pressed."""

    def __init__(self, on_status, interval: float = 0.15):
        self.on_status, self.interval = on_status, interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._saved = None
        self._reading = threading.Lock()

    def __enter__(self) -> "Listener":
        if os.name != "nt":
            import termios

            self._saved = termios.tcgetattr(sys.stdin.fileno())
        self._thread.start()
        return self

    def __exit__(self, *_) -> None:
        self._stop.set()
        self._thread.join(timeout=1)
        self._restore()

    @contextmanager
    def suspended(self):
        """Leave the keyboard to someone else, such as a question asked during the scan."""
        with self._reading:
            self._restore()
            try:
                yield
            finally:
                self._cbreak()

    def _cbreak(self) -> None:
        if self._saved is not None:
            import tty

            tty.setcbreak(sys.stdin.fileno())

    def _restore(self) -> None:
        if self._saved is not None:
            import termios

            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, self._saved)

    def _pressed(self) -> str:
        if os.name == "nt":
            import msvcrt

            if msvcrt.kbhit():
                return msvcrt.getwch()
            time.sleep(self.interval)
            return ""
        import select

        if select.select([sys.stdin], [], [], self.interval)[0]:
            return os.read(sys.stdin.fileno(), 1).decode(errors="replace")
        return ""

    def _run(self) -> None:
        self._cbreak()
        while not self._stop.is_set():
            with self._reading:
                pressed = self._pressed()
            if pressed.lower() == "s" and not self._stop.is_set():
                self._restore()
                try:
                    self.on_status()
                finally:
                    self._cbreak()
