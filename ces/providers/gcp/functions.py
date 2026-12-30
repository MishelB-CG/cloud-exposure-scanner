"""Cloud Functions by name. Requesting a function RUNS it, so only attributed projects are tried."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Tier
from ...core.module import Module
from .common import add, fetch, gcp, in_scope, regions
from .web import classify


class Functions(Module):
    name = "gcp.functions"
    description = "Cloud Functions by name guessing (executes the functions found)"
    tiers = frozenset({Tier.INTRUSIVE})

    def run(self, ctx: Context) -> None:
        projects = in_scope(ctx, gcp(ctx).attributed_projects())
        if not projects:
            ctx.note("not checked: needs a project ID attributed to the target (--project, --seed-file or "
                     "--domain); keyword guesses are never invoked")
            return
        names = ctx.words("gcp_function_names")
        jobs = [(p, r, n) for p in projects for r in regions(ctx) for n in names]
        ctx.debug(f"testing {len(jobs)} function URLs")
        ctx.map(lambda job: self.check(ctx, projects[job[0]], *job), jobs, resume_key=lambda job: "/".join(job))

    def check(self, ctx, origin, project, region, name):
        url = f"https://{region}-{project}.cloudfunctions.net/{name}"
        response = fetch(ctx, url, "http:cloudfunctions", retries=1)
        if response.status_code == 404:
            return
        access, state = classify(response)
        add(ctx, "cloud-function", f"{project}/{name}", origin[0], f"{state}; project {project} ({origin[1]})",
            access=access, url=url, region=region, tier=Tier.INTRUSIVE)
