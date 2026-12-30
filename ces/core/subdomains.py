"""Host names under the target's domains: certificate transparency and a DNS word list."""
from __future__ import annotations

import re

from .context import Context
from .models import Tier

COMMON = ("www cdn assets static media files img images downloads dl content api app portal dev staging test "
          "beta blog shop docs help support auth login m mail status demo").split()
HOSTS = {0: 10, 1: 100, 2: 300, 3: 1000}  # level -> live hosts to crawl
_NAME = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?\.)+[a-z]{2,}")


def certificates(ctx: Context, domain: str) -> list[str]:
    """Names in public certificate logs. This tells crt.sh which domain is being looked at."""
    try:
        response = ctx.http.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                                key="http:crtsh", timeout=60)
        rows = response.json() if response is not None and response.status_code == 200 else None
    except Exception:  # the service is often slow or returns a broken page
        rows = None
    if rows is None:
        ctx.note(f"crt.sh did not answer for {domain}: subdomains come from DNS guesses only", important=True)
        return []
    names = {n.strip().lower().removeprefix("*.") for row in rows for n in str(row.get("name_value", "")).split("\n")}
    return sorted(n for n in names if n.endswith("." + domain) and _NAME.fullmatch(n))


def discover(ctx: Context, domains) -> tuple[list[str], list[str]]:
    """(hosts that resolve, every name worth a CNAME look, including those that do not resolve)."""
    wanted = bool(getattr(ctx.args, "subdomains", False))
    seen: dict[str, None] = {}
    live: dict[str, None] = {}
    for domain in domains:
        live[domain] = live[f"www.{domain.removeprefix('www.')}"] = None
        names = [f"{s}.{domain}" for s in COMMON]
        if wanted and ctx.allows(Tier.THIRDPARTY):
            names += certificates(ctx, domain)
        if wanted and ctx.allows(Tier.QUIET):
            try:
                if ctx.dns.is_wildcard(domain):
                    ctx.note(f"*.{domain} is a wildcard: DNS guessing was skipped", important=True)
                else:
                    names += [f"{w.lower()}.{domain}" for w in ctx.words("subdomains")]
            except Exception as exc:
                ctx.error(f"{type(exc).__name__}: {exc}")
        seen.update(dict.fromkeys([domain, *names]))
    if not wanted:
        return list(live), list(seen)

    found: set = set()
    dangling: set = set()

    def resolve(host: str) -> None:
        if ctx.dns.lookup(host) is not None:
            found.add(host)
        elif ctx.dns.lookup(host, "CNAME"):
            dangling.add(host)

    ctx.map(resolve, [h for h in seen if h not in live], workers=ctx.workers * 4, resume_key=None)
    live.update(dict.fromkeys(h for h in seen if h in found))
    hosts, limit = list(live), HOSTS[ctx.level]
    if len(hosts) > limit:
        ctx.note(f"{len(hosts)} hosts resolve; only the first {limit} are crawled (raise --level)", important=True)
    ctx.note(f"hosts found: {', '.join(hosts[:limit])}")
    common = {f"{s}.{d}" for d in domains for s in COMMON}
    return hosts[:limit], [h for h in seen if h in found or h in dangling or h in common or h in domains]
