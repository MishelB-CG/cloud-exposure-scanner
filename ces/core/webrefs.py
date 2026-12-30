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
    for cloud, kind, pattern in PATTERNS:
        for value in pattern.findall(text):
            value = value.rstrip(".")
            add_reference(into, cloud, kind, value if kind in KEEP_CASE else value.lower(), source)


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


def cnames(ctx: Context, domains, into: dict, dangling: list | None = None) -> None:
    """Where the target's own host names point."""
    hosts = list(dict.fromkeys(h for d in domains for h in [d] + [f"{s}.{d}" for s in SUBDOMAINS]))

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

    ctx.map(check, hosts, resume_key=lambda host: f"dns:{host}")


def references(ctx: Context) -> list[Reference]:
    """Harvested once per run and shared by the provider's module."""
    if "webrefs" not in ctx.state:
        into: dict = {}
        domains = list(ctx.args.domain)
        cnames(ctx, domains, into, ctx.state.setdefault("dangling", []))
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
