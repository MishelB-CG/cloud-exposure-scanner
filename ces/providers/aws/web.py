"""Global names that carry no account ID: IAM Identity Center portals, Beanstalk, ECR Public.

These can only be matched by keyword, so they are never more than 'unverified'.
"""
from __future__ import annotations

from ... import seeds
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import regions

GALLERY = "https://api.us-east-1.gallery.ecr.aws"


class WebNames(Module):
    name = "aws.web"
    description = "access portals, Elastic Beanstalk and ECR Public matching the keywords"
    tiers = frozenset({Tier.QUIET, Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        if not ctx.seeds:
            ctx.note("needs --keyword or --domain: these names carry no account ID")
            return
        names = seeds.permute(ctx.seeds, ctx.words("mutations"), seeds.dns_label, separators=("", "-"), level=ctx.level)
        jobs = []
        if ctx.allows(Tier.QUIET):  # DNS only
            jobs += [("portal", "", n) for n in names]
            jobs += [("beanstalk", r, n) for r in regions(ctx) for n in names]
        if ctx.allows(Tier.VISIBLE):  # request to AWS's public gallery
            jobs += [("gallery", "", n) for n in names]
        ctx.map(lambda job: getattr(self, f"_{job[0]}")(ctx, job[1], job[2]), jobs,
                resume_key=lambda job: "/".join(job))

    def _add(self, ctx, service, resource, region, url, evidence, access=Access.EXISTS, tier=Tier.QUIET):
        ctx.add(Finding("aws", service, resource, access=access, attribution=Attribution.UNVERIFIED,
                        evidence=evidence, region=region, url=url, tier=tier))

    def _portal(self, ctx, region, name):
        host = f"{name}.awsapps.com"
        if ctx.dns.exists(host):
            self._add(ctx, "access-portal", host, "", f"https://{host}/start/", "portal alias resolves; keyword match only")

    def _beanstalk(self, ctx, region, name):
        host = f"{name}.{region}.elasticbeanstalk.com"
        if ctx.dns.exists(host):
            self._add(ctx, "elasticbeanstalk", host, region, f"http://{host}/", "environment CNAME resolves; keyword match only")

    def _gallery(self, ctx, region, name):
        response = ctx.http.post(f"{GALLERY}/describeRepositoryCatalogData", json={"registryAliasName": name},
                                 key="http:ecr-public")
        if response is None:
            raise RuntimeError("ECR Public gallery unreachable")
        if response.status_code in (400, 404):
            return
        if response.status_code != 200:
            raise RuntimeError(f"unexpected ECR Public status {response.status_code}")
        repositories = response.json().get("repositories", [])
        for repo in repositories:
            resource = f"public.ecr.aws/{name}/{repo['repositoryName']}"
            self._add(ctx, "ecr-public", resource, "", f"https://gallery.ecr.aws/{name}/{repo['repositoryName']}",
                      "public repository under a keyword alias", Access.PUBLIC, Tier.VISIBLE)
