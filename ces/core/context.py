"""Everything a module needs at run time. Modules talk to the outside only through this."""
from __future__ import annotations

import argparse
import threading
from collections import Counter
from contextlib import nullcontext
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from ..seeds import NORMAL
from .control import Control, SkipModule, StopScan
from .models import Attribution, Finding, Tier
from .net import DNS_RATE, Dns, Http, RateLimiter
from .progress import Console
from .store import Store


class ModuleAbort(Exception):
    """Raised by a module that cannot produce trustworthy results."""


class Context:
    def __init__(self, args: argparse.Namespace, tiers: frozenset, store: Store, wordlists, seeds: list[str],
                 rate: float = 20.0, workers: int = 16, verbose: bool = False, http: Http | None = None,
                 dns: Dns | None = None):
        self.args = args
        self.tiers = tiers
        self.store = store
        self.wordlists = wordlists
        self.seeds = seeds
        self.workers = workers
        self.verbose = verbose
        self.console = Console(verbose=verbose)
        self.limiter = RateLimiter(rate)
        self.control = self.limiter.control = Control()
        self.limiter.rates["dns"] = getattr(args, "dns_rate", DNS_RATE)
        self.http = http or Http(self.limiter)
        self.dns = dns or Dns(self.limiter)
        self.state: dict = {}                  # shared between modules of one run
        self.listener = None                   # the key listener, when a person is watching
        self.module = ""                       # name of the module now running
        self.errors: Counter = Counter()       # (module, message) -> count
        self.notes: list[str] = []             # coverage gaps, shown in the report
        self._lock = threading.Lock()

    def asking(self):
        """Use around a question to the operator."""
        return self.listener.suspended() if self.listener else nullcontext()

    def allows(self, tier: Tier) -> bool:
        return tier in self.tiers

    @property
    def level(self) -> int:
        return getattr(self.wordlists, "level", NORMAL)

    def words(self, *names: str) -> list[str]:
        return self.wordlists.load(*names)

    def throttle(self, key: str) -> None:
        self.limiter.wait(key)

    def log(self, message: str) -> None:
        self.console.log(message)

    def debug(self, message: str) -> None:
        if self.verbose:
            self.log(self.console.paint(f"  . {message}", "dim"))

    def warn(self, message: str) -> None:
        self.log(self.console.paint(f"[!] {message}", "yellow"))

    def note(self, message: str, important: bool = False) -> None:
        """Record something that was NOT checked, so silence is not read as 'nothing there'.

        Notes go in the report. Only important ones (or all, with -v) are printed live.
        """
        entry = f"{self.module}: {message}"
        with self._lock:
            if entry in self.notes:
                return
            self.notes.append(entry)
        if important:
            self.warn(entry)
        else:
            self.debug(entry)

    def error(self, message: str) -> None:
        with self._lock:
            self.errors[(self.module, message[:200])] += 1

    def add(self, finding: Finding) -> None:
        finding.module = finding.module or self.module
        state = self.store.add(finding)
        if not state or finding.attribution == Attribution.MISMATCH:  # someone else's: not a result
            return
        if state == "new":
            self.console.found()
        self.log(self.console.finding(finding))

    def map(self, fn, items, workers: int | None = None, resume_key=str) -> None:
        """Run fn(item) concurrently. A failing item is counted, not fatal.

        Items finished without error are recorded and skipped on --resume. Use resume_key=None when the
        results live only in memory and must be gathered again.
        """
        todo = [i for i in items if resume_key is None or not self.store.is_done(self.module, resume_key(i))]
        if not todo:
            return
        width = workers or self.workers
        iterator = iter(todo)
        pool = ThreadPoolExecutor(max_workers=width)
        running = {}

        def submit() -> None:
            for item in iterator:
                running[pool.submit(fn, item)] = item
                return

        try:
            with self.console.task(self.module, len(todo)) as progress:
                for _ in range(width * 2):
                    submit()
                while running:
                    # the timeout keeps Ctrl+C working on Windows and while paused
                    finished, _ = wait(running, timeout=0.5, return_when=FIRST_COMPLETED)
                    for future in finished:
                        item = running.pop(future)
                        exc = future.exception()
                        if isinstance(exc, (ModuleAbort, SkipModule, StopScan)):
                            raise exc
                        if exc:
                            self.error(f"{type(exc).__name__}: {exc}")
                        elif resume_key is not None:
                            self.store.mark_done(self.module, resume_key(item))
                        progress.advance(error=bool(exc))
                        submit()
        except KeyboardInterrupt:
            self.control.stop()  # releases paused workers, or the shutdown below would hang
            raise
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
