"""App Engine by project ID, and Cloud Run by the deterministic <service>-<number>.<region>.run.app URL.

A request to a public Cloud Run service runs its code, so that half is intrusive and only uses
project numbers attributed to the target.
"""
from __future__ import annotations

from ... import seeds
from ...core.context import Context
from ...core.models import Access, Tier
from ...core.module import Module
from .common import add, fetch, gcp, in_scope, regions, unexpected

COMMON_SERVICES = ("app", "api", "web", "frontend", "backend", "server", "service", "admin", "auth", "hello")


def classify(response) -> tuple:
    """Access and wording for an HTTP service that answered with something other than 404."""
    status = response.status_code
    if status in (401, 403):
        return Access.PRIVATE, f"exists, anonymous request refused ({status})"
    if status in (301, 302, 303, 307) and "accounts.google.com" in response.headers.get("location", ""):
        return Access.PRIVATE, "exists behind Google sign-in"
    if status == 500:
        return Access.EXISTS, "exists, answered with a server error"
    return Access.PUBLIC, f"answers anonymous requests ({status})"


class WebApps(Module):
    name = "gcp.web"
    description = "App Engine apps, and Cloud Run services of known project numbers"
    tiers = frozenset({Tier.VISIBLE, Tier.INTRUSIVE})

    def run(self, ctx: Context) -> None:
        known = gcp(ctx)
        jobs = []
        if ctx.allows(Tier.VISIBLE):
            ctx.note("an App Engine app that answers 404 on '/' cannot be told apart from no app")
            jobs += [(f"https://{p}.appspot.com/", "app-engine", "", a, f"project {p} ({s})", Tier.VISIBLE)
                     for p, (a, s) in known.candidates(ctx).items()]
        if ctx.allows(Tier.INTRUSIVE):
            jobs += self.cloud_run(ctx)
        ctx.map(lambda job: self.check(ctx, *job), jobs, resume_key=lambda job: job[0])

    def cloud_run(self, ctx: Context) -> list:
        numbers = in_scope(ctx, gcp(ctx).attributed_numbers())
        if not numbers:
            ctx.note("Cloud Run not checked: needs a project number (--project-number, --seed-file or --domain)")
            return []
        ctx.note("a Cloud Run service that answers 404 on '/' is not detected")
        services = list(dict.fromkeys(list(COMMON_SERVICES) + [s for s in ctx.seeds if seeds.dns_label(s)]
                                      + ctx.words("gcp_function_names")))
        jobs = []
        for number, (attribution, source) in numbers.items():
            for region in regions(ctx):
                for service in (s.lower().replace("_", "-") for s in services):
                    if seeds.dns_label(f"{service}-{number}"):
                        jobs.append((f"https://{service}-{number}.{region}.run.app/", "cloud-run", region,
                                     attribution, f"project number {number} ({source})", Tier.INTRUSIVE))
        return list(dict.fromkeys(jobs))

    def check(self, ctx, url, service, region, attribution, origin, tier):
        response = fetch(ctx, url, f"http:{service}", retries=1 if tier == Tier.INTRUSIVE else None)
        if response.status_code == 404:
            return
        if response.status_code > 500:
            raise unexpected(response, service)
        access, state = classify(response)
        add(ctx, service, url.split("/")[2], attribution, f"{state}; {origin}", access=access, url=url,
            region=region, tier=tier)
