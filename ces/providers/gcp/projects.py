"""Project IDs: from the operator, seed files, the target domains' Firebase config and keyword guesses.

Firebase Hosting publishes a site's config at /__/firebase/init.json, which gives the project ID,
its number (messagingSenderId), buckets and web API key.

Three anonymous requests can also show that a project ID exists. Each only proves it positively
(measured on Google's public projects); no answer means unknown, never absent:
  the public certificate of <id>@appspot.gserviceaccount.com is served
  Firestore says the project's database is missing, or is in Datastore mode
  the <id>_cloudbuild bucket exists (weaker: anyone can register a bucket name)
Existence says nothing about ownership, so it never raises a candidate's attribution.
"""
from __future__ import annotations

import json
import uuid

from ...core.context import Context
from ...core.models import Attribution, Tier
from ...core.module import Module
from .common import add, body, fetch, gcp, project_id, stronger, unexpected

CONFIG = "/__/firebase/init.json"
CERTIFICATE = "https://www.googleapis.com/robot/v1/metadata/x509/{}@appspot.gserviceaccount.com"
FIRESTORE = "https://firestore.googleapis.com/v1/projects/{}/databases/(default)/documents/{}"
BUILD_BUCKET = "https://storage.googleapis.com/{}_cloudbuild"


def certificate(ctx: Context, project: str) -> str:
    response = fetch(ctx, CERTIFICATE.format(project), "http:gcp-certs")
    if response.status_code == 200:
        return "App Engine service account certificate is published"
    if response.status_code != 404:
        raise unexpected(response, "certificate")
    return ""


def firestore(ctx: Context, project: str) -> str:
    response = fetch(ctx, FIRESTORE.format(project, f"zz{uuid.uuid4().hex[:12]}"), "http:firestore")
    if response.status_code == 200:
        return "Firestore answers for the project"
    if response.status_code == 404 and "does not exist for project" in response.text:
        return "Firestore reports no database for this existing project"
    if response.status_code == 400 and "Datastore Mode" in response.text:
        return "Firestore reports a Datastore mode database"
    if response.status_code not in (403, 404):  # 403 is also the answer for an unused ID
        raise unexpected(response, "Firestore")
    return ""


def build_bucket(ctx: Context, project: str) -> str:
    response = fetch(ctx, BUILD_BUCKET.format(project), "http:gcs")
    if response.status_code in (200, 403):
        return f"bucket {project}_cloudbuild exists (weaker: bucket names can be registered by anyone)"
    if response.status_code not in (400, 404):
        raise unexpected(response, "bucket")
    return ""


def record(ctx: Context, project: str, evidence: str, url: str = "") -> None:
    """One finding per project; evidence from several sources accumulates."""
    proof = ctx.state.setdefault("gcp.proof", {}).setdefault(project, {})
    proof[evidence] = url
    evidence, url = "; ".join(proof), next((u for u in proof.values() if u), "")
    known = gcp(ctx)
    attribution = known.projects[project][0]
    number = known.number_of.get(project, "")
    add(ctx, "gcp-project", project, attribution, evidence, url=url,
        **({"project_number": number} if number else {}))


class Projects(Module):
    name = "gcp.projects"
    description = "project IDs and numbers from configs, seed files and keywords, with existence checks"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        known = gcp(ctx)
        if ctx.args.org_id:
            ctx.note("--org-id: projects cannot be listed from it; only gcp.authenticated tests access to the organization")
        ctx.note("project existence can only be shown, not ruled out: a candidate that is not listed may still exist")
        for domain in ctx.args.domain:
            for host in dict.fromkeys([domain, f"www.{domain.removeprefix('www.')}"]):
                self.domain(ctx, host)
            self.workspace(ctx, domain)
        ctx.map(lambda item: self.check(ctx, *item), list(known.candidates(ctx).items()),
                resume_key=lambda item: item[0])

    def workspace(self, ctx: Context, domain: str) -> None:
        """DNS signs that the domain uses Google Workspace or has been verified with Google."""
        try:
            mail = ctx.dns.lookup(domain, "MX") or []
            text = ctx.dns.lookup(domain, "TXT") or []
        except Exception as exc:
            ctx.error(f"{type(exc).__name__}: {exc}")
            return
        signs = []
        if any(record.rstrip(".").lower().endswith(("google.com", "googlemail.com")) for record in mail):
            signs.append("mail is delivered to Google")
        if any("google-site-verification=" in record for record in text):
            signs.append("a Google site verification record is published")
        if signs:
            add(ctx, "google-workspace", domain, Attribution.CONFIRMED, "; ".join(signs), tier=Tier.QUIET)

    def domain(self, ctx: Context, host: str) -> None:
        response = ctx.http.get(f"https://{host}{CONFIG}", key="http:target")
        if response is None:
            ctx.note(f"{host} unreachable: its Firebase config was not checked")
            return
        config = body(response) if response.status_code == 200 else {}
        name = str(config.get("projectId", ""))
        if not project_id(name):
            return
        source = f"Firebase config served by {host}"
        known = gcp(ctx)
        known.add_project(name, Attribution.PROBABLE, source, str(config.get("messagingSenderId", "")))
        known.harvest(json.dumps(config), Attribution.PROBABLE, source)
        record(ctx, name, source, f"https://{host}{CONFIG}")

    def check(self, ctx: Context, candidate: str, origin: tuple) -> None:
        signals, failure = [], None
        for probe in (certificate, firestore, build_bucket):
            try:
                signals.append(probe(ctx, candidate))
            except Exception as exc:  # one failing probe must not hide what the others show
                failure = exc
        signals = [signal for signal in signals if signal]
        if signals:
            gcp(ctx).add_project(candidate, *origin)
            record(ctx, candidate, f"{'; '.join(signals)}; {gcp(ctx).projects[candidate][1]}")
        self.hosting(ctx, candidate, origin)
        if failure:
            raise failure  # counted, and retried on --resume

    def hosting(self, ctx: Context, candidate: str, origin: tuple) -> None:
        url = f"https://{candidate}.web.app{CONFIG}"
        response = fetch(ctx, url, "http:firebase-hosting")
        if response.status_code in (403, 404):
            return
        if response.status_code != 200:
            raise RuntimeError(f"unexpected Firebase Hosting status {response.status_code}")
        config = body(response)
        name = str(config.get("projectId", ""))
        if not project_id(name):
            return
        known = gcp(ctx)
        attribution, source = origin
        number = str(config.get("messagingSenderId", ""))
        if name != candidate:  # the site name is taken by some other project
            attribution, source = known.projects.get(name, (Attribution.UNVERIFIED, f"site {candidate}.web.app"))
        known.add_project(name, attribution, source, number)
        if stronger(known.projects[name][0], Attribution.UNVERIFIED):  # never collect a stranger's keys
            known.harvest(json.dumps(config), known.projects[name][0], f"Firebase config of {name}")
        record(ctx, name, f"Firebase config published; {known.projects[name][1]}", url)
