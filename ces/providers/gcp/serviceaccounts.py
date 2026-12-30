"""Which service accounts exist, from Google's public certificate endpoint. The target sees nothing."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Tier
from ...core.module import Module
from ...seeds import DEEP, validator
from .common import add, attributed, fetch, gcp, unexpected

CERTIFICATE = "https://www.googleapis.com/service_accounts/v1/metadata/x509/{}"
NAMES = ("terraform deploy deployer github-actions github gitlab ci cicd build builder backup admin app api web "
         "backend frontend dev prod test staging firebase storage bigquery dataflow pubsub monitoring logging "
         "jenkins ansible packer compute functions cloudrun scheduler service default sa").split()
_account = validator(r"[a-z][a-z0-9\-]*[a-z0-9]", 6, 30)


class ServiceAccounts(Module):
    name = "gcp.serviceaccounts"
    description = "service accounts of the target's projects, from their public certificates"
    tiers = frozenset({Tier.QUIET})

    def run(self, ctx: Context) -> None:
        known = gcp(ctx)
        proven = ctx.state.get("gcp.proof", {})
        projects = {p: v for p, v in known.projects.items() if attributed(v[0]) or p in proven}
        numbers = known.attributed_numbers()
        if not (projects or numbers):
            ctx.note("no project or project number known to belong to the target or to exist")
            return
        words = NAMES + (ctx.words("mutations") if ctx.level >= DEEP else [])
        names = [n for n in dict.fromkeys(words + [f"{s}-{w}" for s in ctx.seeds for w in NAMES] + ctx.seeds)
                 if _account(n)]
        jobs = [(f"{number}-compute@developer.gserviceaccount.com", origin) for number, origin in numbers.items()]
        jobs += [(f"{name}@{project}.iam.gserviceaccount.com", origin)
                 for project, origin in projects.items() for name in names]

        def check(job):
            email, (attribution, source) = job
            response = fetch(ctx, CERTIFICATE.format(email), "http:gcp-certs")
            if response.status_code == 404:
                return
            if response.status_code != 200:
                raise unexpected(response, "certificate")
            add(ctx, "service-account", email, attribution, f"its public certificate is published ({source})",
                access=Access.EXISTS, tier=Tier.QUIET)

        ctx.map(check, jobs, resume_key=lambda job: job[0])
