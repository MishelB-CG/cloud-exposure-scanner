"""Azure DevOps organizations named like the target, and their public projects."""
from __future__ import annotations

from ... import seeds
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module

_org = seeds.validator(r"[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?", 2, 50)
WORDS = ("dev", "devops", "it", "team", "cloud", "eng", "tech", "labs", "software", "group")


class DevOpsOrgs(Module):
    name = "azure.devops"
    description = "Azure DevOps organizations matching the keywords, and public projects"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        if not ctx.seeds:
            ctx.note("needs --keyword or --domain: organizations are found by name")
            return
        names = seeds.permute(ctx.seeds, WORDS, _org, separators=("", "-"), level=ctx.level)
        ctx.map(lambda name: self.check(ctx, name), names, resume_key=str)

    def check(self, ctx: Context, name: str) -> None:
        url = f"https://dev.azure.com/{name}"
        response = ctx.http.get(f"{url}/_apis/projects", params={"api-version": "7.1"}, key="http:devops")
        if response is None:
            raise RuntimeError("Azure DevOps did not answer")
        status = response.status_code
        if status == 404:
            return
        if status == 200 and "json" in response.headers.get("content-type", ""):
            projects = [p["name"] for p in response.json().get("value", []) if p.get("visibility") == "public"]
            access = Access.PUBLIC if projects else Access.EXISTS
            evidence = f"public projects: {', '.join(projects[:20])}" if projects else "no public project listed"
        elif status in (203, 302, 401, 403):
            access, evidence, projects = Access.PRIVATE, "organization exists; sign-in required", []
        else:
            raise RuntimeError(f"unexpected Azure DevOps status {status}")
        ctx.add(Finding("azure", "devops-organization", name, access=access, attribution=Attribution.UNVERIFIED,
                        evidence=f"{evidence}; name match only", url=url, tier=Tier.VISIBLE,
                        details={"public_projects": projects}))
