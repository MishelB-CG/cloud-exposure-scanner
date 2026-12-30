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
        account = ctx.args.account_id
        if ctx.allows(Tier.VISIBLE):
            self._signin(ctx, account, Attribution.CONFIRMED)
        if not ctx.seeds:
            ctx.note("needs --keyword or --domain: other names here carry no account ID")
            return
        names = seeds.permute(ctx.seeds, ctx.words("mutations"), seeds.dns_label, separators=("", "-"), level=ctx.level)
        jobs = []
        if ctx.allows(Tier.QUIET):  # DNS only
            jobs += [("portal", "", n) for n in names]
            jobs += [("beanstalk", r, n) for r in regions(ctx) for n in names]
        if ctx.allows(Tier.VISIBLE):  # request to AWS's public gallery
            jobs += [("gallery", "", n) for n in names]
            jobs += [("alias", "", n) for n in names]
        if ctx.allows(Tier.QUIET):  # the address holds the account ID, so a hit is the target's
            workgroups = list(dict.fromkeys(["default", "default-workgroup"] + list(ctx.seeds) + [
                f"{s}-{w}" for s in ctx.seeds for w in ("dev", "prod", "test", "analytics", "dwh")]))
            jobs += [("redshift", r, n) for r in regions(ctx) for n in workgroups if seeds.dns_label(n)]
        ctx.map(lambda job: getattr(self, f"_{job[0]}")(ctx, job[1], job[2]), jobs,
                resume_key=lambda job: "/".join(job))

    def _add(self, ctx, service, resource, region, url, evidence, access=Access.EXISTS, tier=Tier.QUIET):
        ctx.add(Finding("aws", service, resource, access=access, attribution=Attribution.UNVERIFIED,
                        evidence=evidence, region=region, url=url, tier=tier))

    def _signin(self, ctx, name, attribution):
        """An account ID or alias with a sign-in page answers 302, an unused one 404. No sign-in is attempted."""
        response = ctx.http.get(f"https://{name}.signin.aws.amazon.com", key="http:signin")
        if response is None or response.status_code not in (302, 404):
            ctx.note(f"sign-in page check for {name}: no usable answer")
            return
        if response.status_code == 302:
            host = f"{name}.signin.aws.amazon.com"
            account = attribution == Attribution.CONFIRMED
            ctx.add(Finding("aws", "account" if account else "account-alias", name if account else host,
                            access=Access.EXISTS, attribution=attribution, url=f"https://{host}/", tier=Tier.VISIBLE,
                            evidence="sign-in page exists" + ("" if account else "; keyword match only")))

    def _alias(self, ctx, region, name):
        self._signin(ctx, name, Attribution.UNVERIFIED)

    def _redshift(self, ctx, region, name):
        suffix = f"{ctx.args.account_id}.{region}.redshift-serverless.amazonaws.com"
        if not ctx.dns.is_wildcard(suffix) and ctx.dns.exists(f"{name}.{suffix}"):
            ctx.add(Finding("aws", "redshift-serverless", f"{name}.{suffix}", access=Access.EXISTS,
                            attribution=Attribution.CONFIRMED, region=region, tier=Tier.QUIET,
                            evidence="workgroup endpoint resolves; not connected to"))

    def _portal(self, ctx, region, name):
        host = f"{name}.awsapps.com"
        if not ctx.dns.is_wildcard("awsapps.com") and ctx.dns.exists(host):
            self._add(ctx, "access-portal", host, "", f"https://{host}/start/", "portal alias resolves; keyword match only")

    def _beanstalk(self, ctx, region, name):
        host = f"{name}.{region}.elasticbeanstalk.com"
        if not ctx.dns.is_wildcard(f"{region}.elasticbeanstalk.com") and ctx.dns.exists(host):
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
