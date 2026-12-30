"""Rate-limited HTTP and DNS helpers shared by all providers. Thread-safe."""
from __future__ import annotations

import random
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver
import httpx

from .limits import ceiling

USER_AGENT = "cloud-exposure-scanner"
# DNS goes to the operator's resolver, not to a cloud API, so it has its own, much higher rate
DNS_RATE = 200.0
SLOWEST_DNS = 20.0
TIMEOUTS_BEFORE_SLOWING = 10


class RateLimiter:
    """Evenly spaced slots per key, e.g. 'http:s3' or 'aws:sqs'."""

    def __init__(self, default_rps: float = 20.0):
        self.default_rps = default_rps
        self.rates: dict[str, float] = {}
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()
        self.control = None  # set by the Context: every request is a point to pause or abandon

    def rate_for(self, key: str) -> float:
        rps = self.rates.get(key, self.default_rps)
        cap = ceiling(key)
        return min(rps, cap) if cap else rps

    def wait(self, key: str) -> None:
        if self.control:
            self.control.checkpoint()
        rps = self.rate_for(key)
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next.get(key, now))
            self._next[key] = slot + 1.0 / rps
        if slot > now:
            time.sleep(slot - now)


class Http:
    """Anonymous by default. Redirects are not followed unless asked: they carry information."""

    def __init__(self, limiter: RateLimiter, timeout: float = 10.0, retries: int = 3, client: httpx.Client | None = None):
        self.limiter = limiter
        self.retries = retries
        self.client = client or httpx.Client(
            timeout=timeout,
            headers={"User-Agent": USER_AGENT},
            limits=httpx.Limits(max_connections=100),
        )

    def request(self, method: str, url: str, key: str = "http", retries: int | None = None,
                limit: int = 0, **kwargs) -> httpx.Response | None:
        """Returns None when the host cannot be reached. Retries throttling and server errors.

        Pass retries=1 when a request has effects, such as running the target's code.
        """
        response = None
        attempts = retries or self.retries
        for attempt in range(attempts):
            self.limiter.wait(key)
            try:
                response = self._send(method, url, limit, **kwargs)
            except (httpx.ConnectError, httpx.UnsupportedProtocol, httpx.InvalidURL):
                return None
            except httpx.HTTPError:
                response = None
            if response is not None and response.status_code not in (429, 500, 502, 503, 504):
                return response
            if attempt + 1 < attempts:
                time.sleep((2 ** attempt) * 0.5 + random.random() * 0.25)
        return response

    def _send(self, method: str, url: str, limit: int, **kwargs) -> httpx.Response:
        if not limit:
            return self.client.request(method, url, **kwargs)
        with self.client.stream(method, url, **kwargs) as answer:  # stop reading at the limit
            body = bytearray()
            for chunk in answer.iter_bytes(65536):
                body += chunk
                if len(body) >= limit:
                    break
            headers = [(k, v) for k, v in answer.headers.multi_items()
                       if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
            return httpx.Response(answer.status_code, headers=headers, content=bytes(body[:limit]),
                                  request=answer.request)

    def get(self, url: str, **kwargs):
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs):
        return self.request("HEAD", url, **kwargs)

    def post(self, url: str, **kwargs):
        return self.request("POST", url, **kwargs)


def answers(server, timeout: float) -> bool:
    """True if this DNS server replies at all."""
    probe = dns.resolver.Resolver(configure=False)
    probe.nameservers = [server]
    probe.lifetime = timeout
    try:
        probe.resolve("example.com", "A")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return True
    except dns.exception.DNSException:
        return False
    return True


class Dns:
    def __init__(self, limiter: RateLimiter, timeout: float = 4.0):
        self.limiter = limiter
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = timeout
        self._wildcards: dict[str, bool] = {}
        self._lock = threading.Lock()
        self._checked = False
        self._check_lock = threading.Lock()
        self._timeouts = 0
        self._lock_timeouts = threading.Lock()  # separate: is_wildcard holds _lock while looking up

    def drop_silent_servers(self, timeout: float = 3.0) -> list:
        """Stop using configured servers that never reply; returns those dropped.

        Lookups try servers in order, so dead ones listed first (common with VPN clients) use up the whole
        timeout before a working one is reached. Runs once; keeps the list if no server replies.
        """
        with self._check_lock:
            if self._checked:
                return []
            self._checked = True
            servers = list(self.resolver.nameservers)
            if len(servers) < 2:
                return []
            with ThreadPoolExecutor(max_workers=len(servers)) as pool:
                alive = list(pool.map(lambda server: answers(server, timeout), servers))
            if not any(alive):
                return []
            self.resolver.nameservers = [s for s, ok in zip(servers, alive) if ok]
            return [s for s, ok in zip(servers, alive) if not ok]

    def lookup(self, name: str, rtype: str = "A") -> list[str] | None:
        """Records, [] if the name exists without that type, None if it does not exist.

        Raises dns.exception.DNSException on timeouts, so failures are not read as 'absent'.
        """
        for last in (False, True):
            self.limiter.wait("dns")
            try:
                return [r.to_text().strip('"') for r in self.resolver.resolve(name, rtype)]
            except dns.resolver.NXDOMAIN:
                return None
            except dns.resolver.NoAnswer:
                return []
            except dns.exception.Timeout:
                self.timed_out()
                if last:
                    raise

    def timed_out(self) -> None:
        """A resolver that cannot keep up: halve the rate after every few timeouts."""
        with self._lock_timeouts:
            self._timeouts += 1
            if self._timeouts % TIMEOUTS_BEFORE_SLOWING == 0:
                self.limiter.rates["dns"] = max(SLOWEST_DNS, self.limiter.rate_for("dns") / 2)

    def exists(self, name: str) -> bool:
        return self.lookup(name) is not None

    def is_wildcard(self, suffix: str) -> bool:
        """True if any label resolves under suffix, which makes existence checks meaningless."""
        with self._lock:
            if suffix not in self._wildcards:
                self._wildcards[suffix] = self.exists(f"zz-{uuid.uuid4().hex[:16]}.{suffix}")
            return self._wildcards[suffix]
