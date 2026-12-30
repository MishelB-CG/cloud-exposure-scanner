"""Cloud resources referenced by the target's own website and DNS.

A website also points at other companies' buckets and CDNs, so a reference is only probed when
its name carries a name of the target, or when the operator approves it.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from . import prompt, scripts, subdomains
from .context import Context
from .libraries import is_library
from .models import Access, Attribution, Finding, Tier
from .module import Module

KEY = "http:website"
LIMITS = {0: (20, 80), 1: (200, 600), 2: (600, 2000), 3: (2000, 6000)}  # level -> (pages, scripts)
PER_HOST = {0: 5, 1: 20, 2: 60, 3: 200}
MAX_TEXT = 15_000_000  # bytes read from one file
INTERNAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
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
    ("aws", "api-gateway-portal", rf"{_START}(p-[a-z0-9]+\.apigw-portal\.{_R}\.on\.aws)"),
    ("aws", "database-endpoint", rf"{_START}((?:{_L}\.){{1,3}}{_R}\.rds\.amazonaws\.com)"),
    ("aws", "redshift", rf"{_START}((?:{_L}\.){{1,3}}{_R}\.redshift(?:-serverless)?\.amazonaws\.com)"),
    ("aws", "opensearch", rf"{_START}((?:search|vpc)-{_L}\.{_R}\.es\.amazonaws\.com)"),
    ("aws", "eks-api", rf"{_START}([a-z0-9]{{32}}\.[a-z0-9]{{3}}\.{_R}\.eks\.amazonaws\.com)"),
    ("aws", "message-broker", rf"{_START}((?:{_L}\.){{1,4}}(?:mq|kafka)\.{_R}\.(?:amazonaws\.com|on\.aws))"),
    ("aws", "iot-endpoint", rf"{_START}({_L}\.iot\.{_R}\.amazonaws\.com)"),
    ("aws", "sqs-queue-url", rf"{_START}(sqs\.{_R}\.amazonaws\.com/\d{{12}}/[a-z0-9_\-.]+)"),
    ("aws", "ecr-public-alias", rf"{_START}public\.ecr\.aws/({_L})"),
    ("aws", "access-portal", rf"{_START}({_L}\.awsapps\.com)"),
    ("aws", "aws-access-key-id", r"(?<![A-Z0-9])((?-i:AKIA|ASIA)(?-i:[A-Z0-9]){16})(?![A-Z0-9])"),
    ("aws", "appsync-api-key", r"(?<![a-z0-9])((?-i:da2-)[a-z0-9]{26})(?![a-z0-9])"),
    ("azure", "storage-key", r"(?:AccountKey|SharedAccessKey)=([A-Za-z0-9+/]{42,88}=)"),
    ("azure", "sas-token", r"""sv=\d{4}-\d\d-\d\d[^"'\s<>]{0,300}?sig=([A-Za-z0-9%+/=]{20,})"""),
    ("azure", "app-service-host", rf"{_START}({_L}(?:\.scm)?\.[a-z]+\d?-\d\d\.azurewebsites\.net)"),
    *[("azure", kind, rf"{_START}({_L}\.{suffix})(?![a-z0-9\-])") for kind, suffix in (
        ("key-vault", r"vault\.azure\.net"), ("container-registry", r"azurecr\.io"),
        ("sql-server", r"database\.windows\.net"), ("postgresql", r"postgres\.database\.azure\.com"),
        ("mysql", r"mysql\.database\.azure\.com"), ("cosmos-db", r"documents\.azure\.com"),
        ("service-bus", r"servicebus\.windows\.net"), ("search", r"search\.windows\.net"),
        ("openai", r"openai\.azure\.com"), ("cognitive-services", r"cognitiveservices\.azure\.com"),
        ("ai-services", r"services\.ai\.azure\.com"), ("redis", r"redis\.cache\.windows\.net"),
        ("app-configuration", r"azconfig\.io"), ("iot-hub", r"azure-devices\.net"),
        ("power-pages", r"powerappsportals\.com"))],
    ("azure", "cloud-service", rf"{_START}({_L}(?:\.[a-z0-9]+)?\.cloudapp\.(?:net|azure\.com))"),
    ("azure", "traffic-manager", rf"{_START}({_L}\.trafficmanager\.net)"),
    ("azure", "container-instance", rf"{_START}({_L}\.[a-z0-9]+\.azurecontainer\.io)"),
    ("azure", "kubernetes-api", rf"{_START}((?:{_L}\.){{1,3}}azmk8s\.io)"),
    ("azure", "logic-app", rf"{_START}((?:{_L}\.){{1,2}}logic\.azure\.com)"),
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
    ("gcp", "cloud-run", rf"{_START}({_L}(?:\.{_L})?\.(?:a\.)?run\.app|{_L}\.cloud\.run)"),
    ("gcp", "firebase-app", rf"{_START}({_L}\.[a-z]{{2}}\.r\.appspot\.com)"),  # regional App Engine
    ("gcp", "api-gateway", rf"{_START}({_L}(?:\.{_L})?\.gateway\.dev)"),
    ("gcp", "apigee", rf"{_START}({_L}\.apigee\.net)"),
    ("gcp", "cloud-endpoints", rf"{_START}({_L}\.endpoints\.{_L}\.cloud\.goog)"),
    ("gcp", "looker-report", r"(?:lookerstudio|datastudio)\.google\.com/(?:embed/)?reporting/([0-9a-f\-]{36}|[0-9A-Za-z_\-]{20,})"),
    ("gcp", "api-key", r"(?<![0-9A-Za-z_\-])((?-i:AIza)[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
    ("gcp", "service-account-key", r"""["']private_key_id["']\s*:\s*["']([0-9a-f]{40})["']"""),
    ("gcp", "cloud-function", rf"{_START}({_L}\.cloudfunctions\.net)"),
)]


# Every pattern's match contains one of these, so only the text around them needs searching
ANCHORS = ("amazonaws", "s3://", "cloudfront", ".on.aws", "elasticbeanstalk", "awsapprunner", "amplifyapp", "awsapps",
           "public.ecr.aws", "akia", "asia", "da2-", "accountkey=", "sharedaccesskey=", "sig=", "windows.net", "azure",
           "azconfig.io", "powerappsportals", "cloudapp.", "trafficmanager", "azmk8s", "googleapis.com",
           "cloud.google.com", "gs://", "storagebucket", "projectid", "firebaseio", "firebasedatabase", "firebaseapp",
           "web.app", "appspot.com", "run.app", "cloud.run", "gateway.dev", "apigee.net", "cloud.goog",
           "lookerstudio", "datastudio", "aiza", "private_key_id", "cloudfunctions.net")
COGNITO_ID = re.compile(r"-\d[:_][0-9A-Za-z]{8}")  # pool IDs have no fixed word
MARGIN = 450


def nearby(text: str) -> str:
    """The parts of the text that could hold a match. Scripts run to megabytes; this is what keeps it quick."""
    lower = text.lower()
    if len(lower) != len(text):  # a few characters grow when lowered, which would shift positions
        return text
    spans = [m.span() for m in COGNITO_ID.finditer(text)]
    for anchor in ANCHORS:
        at = lower.find(anchor)
        while at >= 0:
            spans.append((at, at + len(anchor)))
            at = lower.find(anchor, at + 1)
    merged: list = []
    for start, end in sorted(spans):
        start, end = max(0, start - MARGIN), end + MARGIN
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return "\n".join(text[start:end] for start, end in merged)


KEYS = ("aws-access-key-id", "appsync-api-key", "storage-key", "sas-token")  # AWS and Azure credentials
KEEP_CASE = ("cognito-identity-pool", "cognito-user-pool", "api-key", "looker-report") + KEYS
SECRETS = ("api-key", "service-account-key") + KEYS  # shown masked
OWN_SITE = SECRETS  # the target's when its own pages serve them
# a CNAME to one of these that no longer resolves may be open for someone else to claim
CLAIMABLE = {"aws": ("elasticbeanstalk.com", "elb.amazonaws.com", "cloudfront.net"),
             "azure": ("trafficmanager.net", "cloudapp.azure.com", "cloudapp.net", "azurecontainer.io",
                       "azure-api.net", "azurewebsites.net", "core.windows.net", "azureedge.net", "azurefd.net")}
S3_ENDPOINT = re.compile(rf"s3(?:-website)?(?:[.\-](?:dualstack\.)?{_R})?\.amazonaws\.com")
STORAGE_CNAME = "c.storage.googleapis.com"    # <host> CNAME this means a bucket named <host>


def shown(kind: str, value: str) -> str:
    return f"{value[:6]}...{value[-4:]}" if kind in SECRETS else value


def add_reference(into: dict, cloud: str, kind: str, value: str, source: str) -> None:
    found = into.setdefault((cloud, kind, value), Reference(cloud, kind, value))
    if source not in found.sources and len(found.sources) < 5:
        found.sources.append(source)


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
    text = nearby(text)
    for cloud, kind, pattern in PATTERNS:
        for value in pattern.findall(text):
            value = value.rstrip(".")
            add_reference(into, cloud, kind, value if kind in KEEP_CASE else value.lower(), source)


def same_site(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def page_links(html: str) -> tuple[list, list]:
    links = _Links()
    try:
        links.feed(html)
    except (AssertionError, ValueError):  # malformed markup
        pass
    return links.pages, links.scripts


def internal(ctx: Context, url: str) -> bool:
    """True for addresses on your own machine or network, which a hostile page could point us at."""
    host = (urlsplit(url).hostname or "").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        addresses = [host] if ":" in host or host.replace(".", "").isdigit() else ctx.dns.lookup(host) or []
        return any(ipaddress.ip_address(a) in net for a in addresses for net in INTERNAL)
    except ValueError:  # an address written in an unusual way
        return True
    except Exception:  # the lookup failed, so the request will too
        return False


def download(ctx: Context, url: str) -> tuple:
    """(final address, response or None). Redirects are followed one at a time so each can be checked."""
    for _ in range(6):
        if internal(ctx, url):
            ctx.note("addresses on your own machine or network were not requested", important=True)
            return url, None
        try:
            response = ctx.http.get(url, key=KEY, retries=1, limit=MAX_TEXT)
        except Exception as exc:  # a hostile or broken link must not end the crawl
            ctx.error(f"{type(exc).__name__}: {exc}")
            return url, None
        location = response.headers.get("location") if response is not None else None
        if not (location and 300 <= response.status_code < 400):
            return url, response
        url = urljoin(url, location)
    return url, None


def fetch_all(ctx: Context, urls: list[str]) -> list[tuple]:
    """(requested, final, response), in the order asked."""
    results: dict = {}
    ctx.map(lambda url: results.__setitem__(url, download(ctx, url)), urls, resume_key=None)
    return [(url, *results[url]) for url in urls if url in results]


def crawl(ctx: Context, domains, into: dict, hosts: list | None = None) -> None:
    """Pages of each host, and every script they would load unless it is a public library.

    Files are only downloaded and read; no script is ever run.
    """
    max_pages, max_scripts = LIMITS[ctx.level]
    hosts = hosts or [h for d in domains for h in (d, f"www.{d.removeprefix('www.')}")]
    queue = list(dict.fromkeys(f"https://{h}/" for h in hosts))
    seen, script_queue, libraries = set(queue), [], set()
    per_host: dict = {}
    fetched = answered = 0

    def add_script(url: str, source: str) -> None:
        if url in seen or urlsplit(url).scheme not in ("http", "https"):
            return
        seen.add(url)
        if is_library(url, domains):
            libraries.add(url)
        else:
            script_queue.append(url)
            extract(url, source, into)

    while queue and fetched < max_pages:
        batch, queue = queue[:max_pages - fetched], queue[max_pages - fetched:]
        fetched += len(batch)
        for url, final, response in fetch_all(ctx, batch):
            if response is None:
                parts = urlsplit(url)
                plain = f"http://{parts.netloc}/"
                if parts.scheme == "https" and parts.path == "/" and plain not in seen:
                    seen.add(plain)
                    queue.append(plain)
                continue
            if response.status_code >= 400:
                continue
            text = response.text
            answered += 1
            extract(text, final, into)  # the source is where it came from, after redirects
            extract(final, url, into)
            pages, referenced = page_links(text)
            for link in [urljoin(final, x.strip()) for x in referenced] + scripts.references(text, final):
                add_script(urldefrag(link)[0], url)  # script tags, and names inside inline scripts
            for link in pages:
                try:
                    target = urldefrag(urljoin(final, link.strip()))[0]
                    parts = urlsplit(target)
                    host = parts.hostname or ""
                except ValueError:
                    continue
                if parts.scheme not in ("http", "https") or "." not in host or target in seen:
                    continue
                if same_site(host, domains) and not parts.path.lower().endswith(SKIP_EXTENSIONS):
                    seen.add(target)
                    per_host[host] = per_host.get(host, 0) + 1
                    if per_host[host] <= PER_HOST[ctx.level]:
                        queue.append(target)
                else:
                    extract(target, url, into)
    if not answered:
        ctx.note("no page of the target's site could be fetched", important=True)

    loaded, attempts, maps = 0, 0, 0
    while script_queue and loaded < max_scripts and attempts < 3 * max_scripts:  # guessed paths may miss
        batch, script_queue = script_queue[:max_scripts - loaded], script_queue[max_scripts - loaded:]
        attempts += len(batch)
        for url, final, response in fetch_all(ctx, batch):
            if response is None or response.status_code >= 400 \
                    or "text/html" in response.headers.get("content-type", ""):  # a catch-all page, not a script
                continue
            loaded += 1
            text = response.text
            extract(text, url, into)
            for link in scripts.references(text, final):
                add_script(urldefrag(link)[0], url)
            where, inline = scripts.source_map(text, final)
            if where:
                _, answer = download(ctx, where)
                inline = answer.text if answer is not None and answer.status_code == 200 else ""
            if inline:
                maps += 1
                for source in scripts.original_sources(inline):
                    extract(source, where or url, into)
    ctx.note(f"read {answered} page(s), {loaded} script(s) and {maps} source map(s); no script was run")
    if queue or script_queue:
        ctx.note(f"crawl limit reached: {len(queue)} page(s) and {len(script_queue)} script(s) not read "
                 "(raise --level)")
    if libraries:
        ctx.note(f"{len(libraries)} public library or widget script(s) not inspected")


def cnames(ctx: Context, domains, into: dict, dangling: list | None = None, hosts: list | None = None) -> None:
    """Where the target's host names point."""
    hosts = hosts or list(dict.fromkeys(h for d in domains for h in [d] + [f"{s}.{d}" for s in subdomains.COMMON]))

    def check(host: str) -> None:
        for target in ctx.dns.lookup(host, "CNAME") or []:
            target = target.rstrip(".").lower()
            if target == STORAGE_CNAME:
                add_reference(into, "gcp", "gcs-bucket", host, f"DNS CNAME of {host} to Cloud Storage")
                continue
            if S3_ENDPOINT.fullmatch(target):  # a bucket named after the host
                add_reference(into, "aws", "s3-bucket", host, f"DNS CNAME of {host} to S3")
            else:
                extract(target, f"DNS CNAME of {host}", into)
            cloud = next((c for c, suffixes in CLAIMABLE.items()
                          if any(target.endswith("." + s) for s in suffixes)), None)
            if cloud and dangling is not None and not ctx.dns.exists(target):  # DNS only
                dangling.append((cloud, host, target))

    ctx.map(check, hosts, resume_key=None)


def references(ctx: Context) -> list[Reference]:
    """Harvested once per run and shared by the provider's module."""
    if "webrefs" not in ctx.state:
        into: dict = {}
        domains = list(ctx.args.domain)
        hosts, names = subdomains.discover(ctx, domains)
        cnames(ctx, domains, into, ctx.state.setdefault("dangling", []), names)
        crawl(ctx, domains, into, hosts)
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


def served_by_target(ref: Reference, domains) -> bool:
    """A credential in the target's own pages or scripts is the target's to worry about."""
    return ref.kind in OWN_SITE and any(same_site(urlsplit(s).hostname or "", domains) for s in ref.sources)


def select(ctx: Context, refs: list[Reference]) -> tuple[list, list]:
    """(approved, left alone). Approved: named like the target, --approve, or ticked by the operator."""
    approved, unsure = [], []
    patterns = getattr(ctx.args, "approve", [])
    for ref in refs:
        if carries_name(ref, ctx.seeds) or served_by_target(ref, ctx.args.domain) or any(fnmatch.fnmatch(ref.value, p) for p in patterns):
            approved.append(ref)
        else:
            unsure.append(ref)
    if unsure and prompt.interactive() and not getattr(ctx.args, "no_prompt", False):
        labels = [f"{r.kind:22} {shown(r.kind, r.value)}   <- {r.sources[0][:60]}" for r in unsure]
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
    separate: tuple = ()  # kinds with their own confirmation, handled by after()
    description = "resources referenced by the target's website, scripts and DNS (checked only if clearly theirs)"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        if not ctx.args.domain:
            ctx.note("needs --domain: no website to read")
            return
        mine = [r for r in references(ctx) if r.cloud == self.cloud]
        for cloud, host, target in ctx.state.get("dangling", []):
            if cloud == self.cloud:
                ctx.add(Finding(cloud, "dangling-dns", host, access=Access.PUBLIC, attribution=Attribution.CONFIRMED,
                                module=self.name, tier=Tier.QUIET,
                                evidence=f"the target's CNAME points to {target}, which does not resolve: it may be "
                                         "claimable by someone else (not attempted)"))
        own = [r for r in mine if r.kind in self.separate]
        approved, left = select(ctx, [r for r in mine if r.kind not in self.separate])
        for ref in left:  # recorded for the report, never requested
            ctx.store.add(Finding(self.cloud, "web-reference", f"{ref.kind}: {shown(ref.kind, ref.value)}", access=Access.EXISTS,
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
        self.after(ctx, own)

    def after(self, ctx: Context, refs: list[Reference]) -> None:
        pass

    def check(self, ctx: Context, ref: Reference) -> None:
        raise NotImplementedError

    def exposed(self, ctx: Context, ref: Reference) -> None:
        """A credential in client-side code: reported masked, never tried."""
        self.record(ctx, ref, "exposed-credential", f"{ref.kind}: {shown(ref.kind, ref.value)}",
                    "found in the site's files; not verified and never used", access=Access.PUBLIC)

    def record(self, ctx: Context, ref: Reference, service: str, resource: str, evidence: str,
               access: str = Access.EXISTS, url: str = "", tier: Tier = Tier.VISIBLE) -> None:
        ours = carries_name(ref, ctx.seeds) or served_by_target(ref, getattr(ctx.args, "domain", []))
        attribution = Attribution.PROBABLE if ours else Attribution.UNVERIFIED
        ctx.add(Finding(self.cloud, service, resource, access=access, attribution=attribution, url=url, tier=tier,
                        evidence=f"{evidence}; referenced by {ref.sources[0]}"))
