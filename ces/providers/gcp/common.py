"""Target knowledge shared by the GCP modules: project IDs and numbers, harvested seeds, attribution.

Attribution follows where an identifier came from:
  confirmed   the operator's --project / --project-number (and numbers provider data maps to them)
  probable    referenced by the target's own domain config or by a --seed-file
  unverified  keyword guess; a hit is never read as belonging to the target
Anything that runs target code, uses their quota or shows them the operator's identity is limited
to confirmed and probable identifiers (PLAN.md section 4).
"""
from __future__ import annotations

import re
import threading
from pathlib import Path

from ... import seeds
from ...core import scope
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier

# Regions tried when --region is not given. Not every GCP region.
REGIONS = ("us-central1", "us-east1", "us-east4", "us-west1", "europe-west1", "europe-west2", "europe-west3",
           "asia-east1", "asia-northeast1", "asia-south1", "asia-southeast1", "australia-southeast1",
           "northamerica-northeast1", "southamerica-east1")
ENVIRONMENTS = ("dev", "prod", "staging", "stage", "test", "qa", "uat", "app", "web", "api", "demo", "sandbox",
                "backend", "mobile", "firebase")

project_id = seeds.validator(r"[a-z][a-z0-9\-]*[a-z0-9]", 6, 30)
_bucket_chars = seeds.validator(r"[a-z0-9](?!.*\.\.)[a-z0-9._\-]*[a-z0-9]", 3, 222)

_RANK = {Attribution.CONFIRMED: 3, Attribution.PROBABLE: 2, Attribution.UNVERIFIED: 1}
_ID = r"[a-z][a-z0-9\-]{4,28}[a-z0-9]"

API_KEY = re.compile(r"(?<![0-9A-Za-z_\-])AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")
_PROJECT_PATTERNS = [re.compile(p) for p in (
    rf"""["']?(?:projectId|project_id|PROJECT_ID)["']?\s*[:=]\s*["']({_ID})["']""",
    rf"""name=["'](?:project_id|gcp_project)["'][^>]*>\s*({_ID})\s*<""",
    rf"""<key>PROJECT_ID</key>\s*<string>({_ID})</string>""",
    rf"""[a-z0-9\-]+@({_ID})\.iam\.gserviceaccount\.com""",
    rf"""(?<![\w.\-])({_ID})@appspot\.gserviceaccount\.com""",
    rf"""(?<![a-z0-9\-])({_ID})\.[a-z]{{2}}\.r\.appspot\.com""",
    rf"""(?<![a-z0-9\-])({_ID})\.(?:firebaseapp\.com|appspot\.com|web\.app|firebasestorage\.app)""",
    r"""(?<![a-z0-9\-])([a-z0-9\-]+)(?:\.[a-z0-9\-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)""",
    rf"""(?<![a-z0-9\-])[a-z]+-[a-z]+\d-({_ID})\.cloudfunctions\.net""",
)]
_NUMBER_PATTERNS = [re.compile(p) for p in (
    r"""["']?(?:messagingSenderId|project_number|projectNumber|GCM_SENDER_ID)["']?\s*[:=]\s*["']?(\d{6,15})(?!\d)""",
    r"""name=["'](?:gcm_defaultSenderId|project_number)["'][^>]*>\s*(\d{6,15})\s*<""",
    r"""<key>GCM_SENDER_ID</key>\s*<string>(\d{6,15})</string>""",
    r"""(?<!\d)(\d{6,15})-compute@developer\.gserviceaccount\.com""",
    r"""(?<![\d:])1:(\d{6,15}):(?:web|android|ios):[0-9a-f]+""",
)]
_BUCKET_PATTERNS = [re.compile(p) for p in (
    r"""gs://([a-z0-9][a-z0-9._\-]+[a-z0-9])""",
    r"""(?:storage\.googleapis\.com|storage\.cloud\.google\.com)/(?!storage/|download/|upload/)([a-z0-9][a-z0-9._\-]+[a-z0-9])""",
    r"""firebasestorage\.googleapis\.com/v0/b/([a-z0-9][a-z0-9._\-]+[a-z0-9])""",
    r"""["']?(?:storageBucket|storage_bucket|STORAGE_BUCKET)["']?\s*[:=]\s*["']([a-z0-9][a-z0-9._\-]+[a-z0-9])["']""",
    r"""name=["']google_storage_bucket["'][^>]*>\s*([a-z0-9][a-z0-9._\-]+[a-z0-9])\s*<""",
)]
_DATABASE = re.compile(r"""https://[a-z0-9\-]+(?:\.[a-z0-9\-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)""")


def bucket_name(name: str) -> bool:
    return (_bucket_chars(name) and all(len(part) <= 63 for part in name.split("."))
            and (len(name) <= 63 or "." in name))


def stronger(first: str, second: str) -> bool:
    return _RANK.get(first, 0) > _RANK.get(second, 0)


def attributed(attribution: str) -> bool:
    return attribution in (Attribution.CONFIRMED, Attribution.PROBABLE)


class Gcp:
    def __init__(self):
        self.projects: dict[str, tuple[str, str]] = {}   # id -> (attribution, source)
        self.numbers: dict[str, tuple[str, str]] = {}    # number -> (attribution, source)
        self.number_of: dict[str, str] = {}              # id -> number, only from provider or config data
        self.keys: dict[str, str] = {}                   # API key -> source
        self.buckets: dict[str, str] = {}                # name -> source
        self.databases: dict[str, tuple[str, str]] = {}  # Realtime Database URL -> (attribution, source)
        self._lock = threading.RLock()

    @staticmethod
    def _keep(table: dict, key: str, attribution: str, source: str) -> None:
        if key not in table or stronger(attribution, table[key][0]):
            table[key] = (attribution, source)

    def add_number(self, number: str, attribution: str, source: str) -> None:
        with self._lock:
            self._keep(self.numbers, number, attribution, source)

    def add_project(self, project: str, attribution: str, source: str, number: str = "") -> None:
        with self._lock:
            self._keep(self.projects, project, attribution, source)
            if number:
                self.number_of[project] = number
                best, origin = self.projects[project]
                self.add_number(number, best, origin)

    def harvest(self, text: str, attribution: str, source: str) -> None:
        """Pull identifiers out of an app config, JavaScript or decompiled app."""
        projects, numbers = [], []
        for pattern in _PROJECT_PATTERNS:
            for found in pattern.findall(text):
                name = found.split("-dot-")[-1].removesuffix("-default-rtdb")
                if project_id(name) and name not in projects:
                    projects.append(name)
        for pattern in _NUMBER_PATTERNS:
            numbers += [n for n in pattern.findall(text) if n not in numbers]
        with self._lock:
            # one project and one number in the same file belong together
            pair = numbers[0] if len(projects) == 1 and len(numbers) == 1 else ""
            for name in projects:
                self.add_project(name, attribution, source, pair)
            for number in numbers:
                self.add_number(number, attribution, source)
            for key in API_KEY.findall(text):
                self.keys.setdefault(key, source)
            for pattern in _BUCKET_PATTERNS:
                for name in pattern.findall(text):
                    if bucket_name(name):
                        self.buckets.setdefault(name, source)
            for url in _DATABASE.findall(text):
                self._keep(self.databases, url, attribution, source)

    def attributed_projects(self) -> dict:
        return {p: v for p, v in self.projects.items() if attributed(v[0])}

    def attributed_numbers(self) -> dict:
        return {n: v for n, v in self.numbers.items() if attributed(v[0])}

    def candidates(self, ctx: Context) -> dict:
        """Every project ID worth an existence check: known ones first, then keyword guesses."""
        out = dict(self.projects)
        guesses = seeds.permute(ctx.seeds, ENVIRONMENTS, project_id, separators=("-", ""), level=ctx.level)
        for name in guesses:
            out.setdefault(name, (Attribution.UNVERIFIED, "keyword guess"))
        return out


def gcp(ctx: Context) -> Gcp:
    if "gcp" in ctx.state:
        return ctx.state["gcp"]
    known = Gcp()
    for name in ctx.args.project:
        known.add_project(name, Attribution.CONFIRMED, "given with --project")
    for number in ctx.args.project_number:
        known.add_number(number, Attribution.CONFIRMED, "given with --project-number")
    for path in ctx.args.seed_file:
        data = Path(path).read_bytes()
        if data[:4] == b"PK\x03\x04":
            ctx.note(f"seed file {Path(path).name} is a zip/APK: extract its text first, it was not parsed")
            continue
        known.harvest(data.decode("utf-8", errors="replace"), Attribution.PROBABLE, f"seed file {Path(path).name}")
    for finding in ctx.store.findings():  # --resume: what earlier runs learned
        if finding.provider == "gcp" and finding.service == "gcp-project":
            known.add_project(finding.resource, finding.attribution, finding.evidence,
                              finding.details.get("project_number", ""))
    ctx.state["gcp"] = known
    return known


def in_scope(ctx: Context, found: dict) -> dict:
    """For intrusive checks: with --scope, identifiers discovered during the run must be listed too."""
    path = getattr(ctx.args, "scope", None)
    if not path:
        return found
    allowed = scope.load(path)
    kept = {k: v for k, v in found.items() if v[0] == Attribution.CONFIRMED or k in allowed}
    for name in sorted(set(found) - set(kept)):
        ctx.note(f"{name} was discovered but is not in the scope file: no intrusive checks on it")
    return kept


def regions(ctx: Context) -> list[str]:
    if ctx.args.region:
        return ctx.args.region
    ctx.note(f"only {len(REGIONS)} common regions were tried; add others with --region")
    return list(REGIONS)


def fetch(ctx: Context, url: str, key: str, method: str = "GET", **kwargs):
    """A response that means something; anything else raises so it is never read as 'absent'."""
    response = ctx.http.request(method, url, key=key, **kwargs)
    host = url.split("/")[2]
    if response is None:
        raise RuntimeError(f"{host} unreachable")
    if response.status_code in (429, 502, 503, 504):
        raise RuntimeError(f"{host} throttled or unavailable ({response.status_code})")
    return response


def unexpected(response, what: str) -> RuntimeError:
    return RuntimeError(f"unexpected {what} status {response.status_code}")


def body(response) -> dict:
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def add(ctx: Context, service: str, resource: str, attribution: str, evidence: str, access: str = Access.EXISTS,
        url: str = "", region: str = "", tier: Tier = Tier.VISIBLE, **details) -> None:
    ctx.add(Finding("gcp", service, resource, access=access, attribution=attribution, evidence=evidence,
                    region=region, url=url, tier=tier, details=details))
