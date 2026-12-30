"""Pause, skip and stop a running scan.

Every request passes through RateLimiter.wait(), which calls checkpoint() here, so pausing or
skipping works in any module without the module knowing about it.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager


class SkipModule(BaseException):
    """Not an Exception, so modules' own error handling cannot swallow it."""


class StopScan(BaseException):
    def __init__(self, checkpoint: bool = False):
        super().__init__("stopped")
        self.checkpoint = checkpoint


class Control:
    def __init__(self):
        self._go = threading.Event()
        self._go.set()
        self._local = threading.local()
        self._skip = False
        self._stop: bool | None = None  # None: not stopping, else whether to checkpoint
        self.planned: list[str] = []
        self.finished: set[str] = set()
        self.disabled: set[str] = set()  # deselected by the user
        self.skipped: set[str] = set()
        self.active = ""

    def checkpoint(self) -> None:
        """Blocks while paused; raises if the current module or the scan is to be abandoned."""
        if getattr(self._local, "shielded", False):
            return
        self._go.wait()
        if self._stop is not None:
            raise StopScan(self._stop)
        if self._skip:
            raise SkipModule()

    @contextmanager
    def shield(self):
        """For clean-up requests, which must go through even when stopping or skipping."""
        before = getattr(self._local, "shielded", False)
        self._local.shielded = True
        try:
            yield
        finally:
            self._local.shielded = before

    def pause(self) -> None:
        self._go.clear()

    def resume(self) -> None:
        self._go.set()

    def skip(self) -> None:
        if self.active:
            self._skip = True

    def stop(self, checkpoint: bool = False) -> None:
        self._stop = checkpoint
        self._go.set()

    def begin(self, module: str) -> None:
        self.checkpoint()
        self._skip = False
        self.active = module

    def end(self) -> None:
        self.finished.add(self.active)
        self.active, self._skip = "", False
