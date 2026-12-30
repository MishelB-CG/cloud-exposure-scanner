"""Offline test doubles. No test touches the network."""
from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

import httpx

from ces.core import modes
from ces.core.context import Context
from ces.core.net import Http, RateLimiter
from ces.core.store import Store
from ces.wordlists import Wordlists


class FakeDns:
    def __init__(self, existing=()):
        self.existing = set(existing)

    def lookup(self, name, rtype="A"):
        return ["192.0.2.1"] if name in self.existing else None

    def exists(self, name):
        return name in self.existing

    def is_wildcard(self, suffix):
        return False


def context(handler=None, mode=None, seeds=("acme",), words=None, **args) -> Context:
    """A Context whose HTTP goes to handler(request) and whose wordlists are the given dict."""
    words = words or {}
    cache = Path(tempfile.mkdtemp())
    wordlists = Wordlists(cache=cache)
    for name in wordlists.manifest:
        wordlists.path(name).write_text("\n".join(words.get(name, [])), encoding="utf-8")
    limiter = RateLimiter(10_000)
    client = httpx.Client(transport=httpx.MockTransport(handler or (lambda r: httpx.Response(404))))
    ctx = Context(argparse.Namespace(**args), modes.resolve(mode), Store(), wordlists, list(seeds), workers=4,
                  http=Http(limiter, retries=1, client=client), dns=FakeDns())
    ctx.limiter, limiter.control = limiter, ctx.control
    ctx.log = lambda message: None
    return ctx
