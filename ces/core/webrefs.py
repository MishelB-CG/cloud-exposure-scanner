"""Cloud resources referenced by the target's own website and DNS.

A website also points at other companies' buckets and CDNs, so a reference is only probed when
its name carries a name of the target, or when the operator approves it.
"""
from __future__ import annotations

import fnmatch
import re
import sys
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from . import prompt
from .context import Context
from .models import Access, Attribution, Finding, Tier
from .module import Module

KEY = "http:website"
LIMITS = {0: (10, 40), 1: (40, 150), 2: (120, 400), 3: (300, 1000)}  # level -> (pages, scripts)
MAX_TEXT = 3_000_000
SUBDOMAINS = ("www cdn assets static media files img images downloads dl content api app portal dev staging test "
              "beta blog shop docs help support auth login m mail status demo").split()
SKIP_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".pdf", ".zip", ".mp4", ".woff",
                   ".woff2", ".ttf", ".css")

_R = r"[a-z]{2}(?:-gov)?-[a-z]+-\d"  # an AWS region
_B = r"[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]"  # a bucket name
_L = r"[a-z0-9][a-z0-9\-]*"  # one DNS label
_START = r"(?<![a-z0-9.\-])"
# (cloud, kind, pattern); group 1 is what identifies the resource
PATTERNS = [(cloud, kind, re.compile(pattern, re.I)) for cloud, kind, pattern in (
    ("aws", "s3-bucket", rf"{_START}({_B})\.s3(?:-website)?(?:[.\-](?:dualstack\.)?{_R})?\.amazonaws\.com"),
    ("aws", "s3-bucket", rf"{_START}s3(?:[.\-](?:dualstack\.)?{_R})?\.amazonaws\.com/({_B})"),
    ("aws", "s3-bucket", rf"(?<![a-z0-9])s3://({_B})"),
    ("aws", "cloudfront", rf"{_START}([a-z0-9]{{10,16}}\.cloudfront\.net)"),
    ("aws", "api-gateway", rf"{_START}([a-z0-9]{{10}}\.execute-api\.{_R}\.amazonaws\.com)"),
    ("aws", "lambda-url", rf"{_START}([a-z0-9]{{32}}\.lambda-url\.{_R}\.on\.aws)"),
    ("aws", "load-balancer", rf"{_START}({_L}\.{_R}\.elb\.amazonaws\.com)"),
    ("aws", "appsync-api", rf"{_START}([a-z0-9]{{26}}\.appsync-api\.{_R}\.amazonaws\.com)"),
    ("aws", "beanstalk", rf"{_START}({_L}(?:\.{_R})?\.elasticbeanstalk\.com)"),
    ("aws", "app-runner", rf"{_START}({_L}\.{_R}\.awsapprunner\.com)"),
    ("aws", "amplify-app", rf"{_START}((?:{_L}\.)?d[a-z0-9]{{12,14}}\.amplifyapp\.com)"),
    ("aws", "cognito-identity-pool", rf"(?<![\w\-])({_R}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}})"),
    ("aws", "cognito-user-pool", rf"(?<![\w\-])({_R}_[A-Za-z0-9]{{9}})(?![\w\-])"),
    ("azure", "storage-account", rf"{_START}([a-z0-9]{{3,24}})\.(?:blob|file|queue|table|dfs|z\d+\.web)\.core\.windows\.net"),
    ("azure", "app-service", rf"{_START}({_L})\.azurewebsites\.net"),
    ("azure", "cdn-endpoint", rf"{_START}({_L}(?:\.z\d+)?\.(?:azureedge\.net|azurefd\.net))"),
    ("azure", "static-web-app", rf"{_START}((?:{_L}\.)+azurestaticapps\.net)"),
    ("azure", "container-app", rf"{_START}((?:{_L}\.){{2,3}}azurecontainerapps\.io)"),
    ("azure", "api-management", rf"{_START}({_L}\.azure-api\.net)"),
    ("gcp", "gcs-bucket", rf"(?:storage\.googleapis\.com|storage\.cloud\.google\.com)/(?!storage/|download/|upload/)({_B})"),
    ("gcp", "gcs-bucket", rf"{_START}({_B})\.storage\.googleapis\.com"),
    ("gcp", "gcs-bucket", rf"(?<![a-z0-9])gs://({_B})"),
    ("gcp", "gcs-bucket", r"""storageBucket["']?\s*[:=]\s*["']([a-z0-9][a-z0-9._\-]+[a-z0-9])["']"""),
    ("gcp", "project", r"""projectId["']?\s*[:=]\s*["']([a-z][a-z0-9\-]{4,28}[a-z0-9])["']"""),
    ("gcp", "firebase-database", rf"(https://{_L}(?:\.{_L})?\.(?:firebaseio\.com|firebasedatabase\.app))"),
    ("gcp", "firebase-app", rf"{_START}({_L}\.(?:firebaseapp\.com|web\.app|appspot\.com))"),
    ("gcp", "cloud-run", rf"{_START}({_L}(?:\.{_L})?\.(?:a\.)?run\.app)"),
    ("gcp", "cloud-function", rf"{_START}({_L}\.cloudfunctions\.net)"),
)]


@dataclass
class Reference:
    cloud: str
    kind: str
    value: str
    sources: list = field(default_factory=list)  # pages, scripts or DNS names that mention it


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.pages, self.scripts = [], []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag == "a" and values.get("href"):
            self.pages.append(values["href"])
        elif tag == "link" and values.get("href") and values.get("rel") in ("preload", "modulepreload"):
            self.scripts.append(values["href"])


def extract(text: str, source: str, into: dict) -> None:
    text = text.replace("\\/", "/").replace("\\u002F", "/").replace("%2F", "/").replace("%3A", ":")
    for cloud, kind, pattern in PATTERNS:
        for value in pattern.findall(text):
            value = value.rstrip(".")
            value = value if kind.startswith("cognito") else value.lower()
            found = into.setdefault((cloud, kind, value), Reference(cloud, kind, value))
            if source not in found.sources and len(found.sources) < 5:
                found.sources.append(source)


def same_site(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def crawl(ctx: Context, domains, into: dict) -> None:
    """Pages of the target's site, and the scripts those pages load (from wherever they are served)."""
    max_pages, max_scripts = LIMITS[ctx.level]
    pages = [f"https://{host}/" for d in domains for host in dict.fromkeys([d, f"www.{d.removeprefix('www.')}"])]
    seen, scripts = set(pages), []

    def get(url: str):
        try:
            response = ctx.http.get(url, key=KEY, follow_redirects=True, retries=1)
        except Exception as exc:  # a hostile or broken link must not end the crawl
            ctx.error(f"{type(exc).__name__}: {exc}")
            return None
        if response is None or response.status_code >= 400:
            return None
        return response

    fetched = 0
    while pages and fetched < max_pages:
        url = pages.pop(0)
        response = get(url)
        fetched += 1
        if response is None:
            continue
        text = response.text[:MAX_TEXT]
        extract(text, url, into)
        extract(str(response.url), url, into)
        links = _Links()
        try:
            links.feed(text)
        except (AssertionError, ValueError):  # malformed markup
            pass
        for link, bucket in [(x, "page") for x in links.pages] + [(x, "script") for x in links.scripts]:
            try:
                target = urldefrag(urljoin(str(response.url), link.strip()))[0]
                parts = urlsplit(target)
                host = parts.hostname or ""
            except ValueError:
                continue
            if parts.scheme not in ("http", "https") or "." not in host or host.replace(".", "").isdigit() \
                    or target in seen:
                continue
            if bucket == "script":
                seen.add(target)
                scripts.append(target)
                extract(target, url, into)
            elif same_site(host, domains) and not parts.path.lower().endswith(SKIP_EXTENSIONS):
                seen.add(target)
                pages.append(target)
            else:
                extract(target, url, into)
    if not fetched:
        ctx.note("no page of the target's site could be fetched")

    def script(url: str) -> None:
        response = get(url)
        if response is not None:
            extract(response.text[:MAX_TEXT], url, into)

    ctx.map(script, scripts[:max_scripts])


def cnames(ctx: Context, domains, into: dict) -> None:
    """Where the target's own host names point."""
    hosts = list(dict.fromkeys(h for d in domains for h in [d] + [f"{s}.{d}" for s in SUBDOMAINS]))

    def check(host: str) -> None:
        for target in ctx.dns.lookup(host, "CNAME") or []:
            extract(target.rstrip("."), f"DNS CNAME of {host}", into)

    ctx.map(check, hosts, resume_key=lambda host: f"dns:{host}")


def references(ctx: Context) -> list[Reference]:
    """Harvested once per run and shared by the provider's module."""
    if "webrefs" not in ctx.state:
        into: dict = {}
        domains = list(ctx.args.domain)
        cnames(ctx, domains, into)
        crawl(ctx, domains, into)
        ctx.state["webrefs"] = list(into.values())
    return ctx.state["webrefs"]


def carries_name(ref: Reference, seeds) -> str:
    """The target's name found in the resource's own name, or ''. Opaque IDs never match."""
    name = ref.value.split("://")[-1]
    if ref.kind != "s3-bucket" and ref.kind != "gcs-bucket":
        name = name.split(".")[0]
    plain = re.sub(r"[^a-z0-9]", "", name.lower())
    for seed in seeds:
        wanted = re.sub(r"[^a-z0-9]", "", seed.lower())
        if len(wanted) >= 4 and wanted in plain:
            return seed
    return ""


def select(ctx: Context, refs: list[Reference]) -> tuple[list, list]:
    """(approved, left alone). Approved: named like the target, --approve, or ticked by the operator."""
    approved, unsure = [], []
    patterns = getattr(ctx.args, "approve", [])
    for ref in refs:
        if carries_name(ref, ctx.seeds) or any(fnmatch.fnmatch(ref.value, p) for p in patterns):
            approved.append(ref)
        else:
            unsure.append(ref)
    if unsure and prompt.interactive() and not getattr(ctx.args, "no_prompt", False):
        labels = [f"{r.kind:22} {r.value}   <- {r.sources[0][:60]}" for r in unsure]
        with ctx.asking():
            print(f"\nThe site refers to {len(unsure)} resource(s) that are not clearly the target's (they may "
                  "belong to a vendor or another company). Tick the ones you are authorized to check.", file=sys.stderr)
            ticked = prompt.multiselect("Check these too:", labels, set())
        approved += [r for i, r in enumerate(unsure) if i in ticked]
        unsure = [r for i, r in enumerate(unsure) if i not in ticked]
    return approved, unsure


class Website(Module):
    """Base of <provider>.website; subclasses set `cloud` and implement check()."""

    cloud = ""
    description = "resources referenced by the target's website, scripts and DNS (checked only if clearly theirs)"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        if not ctx.args.domain:
            ctx.note("needs --domain: no website to read")
            return
        mine = [r for r in references(ctx) if r.cloud == self.cloud]
        approved, left = select(ctx, mine)
        for ref in left:  # recorded for the report, never requested
            ctx.store.add(Finding(self.cloud, "web-reference", f"{ref.kind}: {ref.value}", access=Access.EXISTS,
                                  attribution=Attribution.UNVERIFIED, module=self.name,
                                  evidence=f"referenced by {ref.sources[0]}; NOT checked (not clearly the target's)"))
        if left:
            ctx.note(f"{len(left)} referenced resource(s) not clearly the target's were not checked; they are in "
                     "the report. Use --approve PATTERN to include them", important=True)
        for ref in approved:
            try:
                self.check(ctx, ref)
            except Exception as exc:
                ctx.error(f"{type(exc).__name__}: {exc}")

    def check(self, ctx: Context, ref: Reference) -> None:
        raise NotImplementedError

    def record(self, ctx: Context, ref: Reference, service: str, resource: str, evidence: str,
               access: str = Access.EXISTS, url: str = "", tier: Tier = Tier.VISIBLE) -> None:
        attribution = Attribution.PROBABLE if carries_name(ref, ctx.seeds) else Attribution.UNVERIFIED
        ctx.add(Finding(self.cloud, service, resource, access=access, attribution=attribution, url=url, tier=tier,
                        evidence=f"{evidence}; referenced by {ref.sources[0]}"))
