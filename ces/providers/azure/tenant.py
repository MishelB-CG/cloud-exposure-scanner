"""Tenant metadata from Microsoft's sign-in service. The target sees none of these requests."""
from __future__ import annotations

import re

from ... import seeds
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import (LOGIN, ONMICROSOFT, add_seeds, discovered, judge, onmicrosoft_labels, openid_tenant,
                     request, tenants)

# Microsoft 365 DKIM records point at a host that embeds the tenant's initial domain
DKIM_TARGET = re.compile(r"_domainkey\.([a-z0-9\-]+)\.(?:onmicrosoft\.com|[a-z]-v1\.dkim\.mail\.microsoft)\.?$", re.I)
SUFFIXES = ("inc", "corp", "group", "ltd", "llc", "co", "hq", "it", "tech", "cloud", "online", "io", "app",
            "labs", "dev", "test", "prod", "lab", "sandbox", "demo", "global", "holdings", "security")


class TenantInfo(Module):
    name = "azure.tenant"
    description = "tenant ID, federation and brand of the domains; onmicrosoft.com name guesses"

    def run(self, ctx: Context) -> None:
        known = tenants(ctx)
        if onmicrosoft_labels(ctx.args.domain):  # the generic label cli.py derived is not a name of the target
            ctx.seeds[:] = [s for s in ctx.seeds if s != "onmicrosoft"]
        if ctx.args.tenant_id and openid_tenant(ctx, ctx.args.tenant_id) is None:
            ctx.note(f"tenant {ctx.args.tenant_id} does not exist in this Azure cloud")
            del known[ctx.args.tenant_id]
        for tenant, evidence in known.items():
            self.add(ctx, "tenant", tenant, Attribution.CONFIRMED, evidence, f"{LOGIN}/{tenant}/v2.0")
        for subscription, tenant in ctx.state["azure.subscriptions"].items():
            self.add(ctx, "subscription", subscription, Attribution.CONFIRMED,
                     f"401 challenge names tenant {tenant}", "", {"tenant_id": tenant})
        for domain in ctx.args.domain:
            if domain in ctx.state["azure.domains"]:
                self.realm(ctx, domain, ctx.state["azure.domains"][domain])
        if not ctx.args.domain:
            ctx.note("no --domain: domains cannot be listed from a tenant ID, so names come from --keyword only")
        self.onmicrosoft(ctx)

    def add(self, ctx, service, resource, attribution, evidence, url="", details=None):
        ctx.add(Finding("azure", service, resource, access=Access.EXISTS, attribution=attribution,
                        evidence=evidence, url=url, tier=Tier.QUIET, details=details or {}))

    def realm(self, ctx: Context, domain: str, tenant: str) -> None:
        response = request(ctx, "GET", f"{LOGIN}/getuserrealm.srf",
                           params={"login": f"user@{domain}", "json": "1"}, key="http:login")
        data = response.json() if response.status_code == 200 else {}
        if not data:
            ctx.note(f"user realm of {domain} not read (status {response.status_code})")
        details = {"tenant_id": tenant, "namespace": data.get("NameSpaceType", ""),
                   "brand": data.get("FederationBrandName", ""), "auth_url": data.get("AuthURL", "")}
        if details["brand"] and details["brand"].lower() != "default directory":
            add_seeds(ctx, seeds.keywords([details["brand"]]))
        evidence = f"domain of tenant {tenant}; {details['namespace'] or 'realm unknown'}"
        if details["brand"]:
            evidence += f"; brand '{details['brand']}'"
        if details["auth_url"]:
            evidence += f"; federated to {details['auth_url'].split('?')[0]}"
        self.add(ctx, "tenant-domain", domain, Attribution.CONFIRMED, evidence, details=details)

    def onmicrosoft(self, ctx: Context) -> None:
        label = seeds.validator(r"[a-z0-9]+", 1, 27)
        names = seeds.permute(ctx.seeds, SUFFIXES, label, separators=("",), level=ctx.level)
        published = self.dkim(ctx)
        names = list(dict.fromkeys(published + names))
        if not names:
            ctx.note("no names to guess onmicrosoft.com domains from (give --domain or --keyword)")

        def check(name: str) -> None:
            domain = name + ONMICROSOFT
            if domain in ctx.args.domain:
                return
            tenant = openid_tenant(ctx, domain)
            if tenant:
                attribution, evidence = judge(ctx, tenant, "OpenID configuration")
                self.add(ctx, "tenant-domain", domain, attribution, evidence, details={"tenant_id": tenant})

        ctx.map(check, names)
        mine = [f.resource for f in discovered(ctx, "tenant-domain") if f.attribution == Attribution.CONFIRMED]
        add_seeds(ctx, onmicrosoft_labels(mine + ctx.args.domain))
        self.sharepoint(ctx, onmicrosoft_labels(mine))

    def dkim(self, ctx: Context) -> list[str]:
        found = []
        for domain in ctx.args.domain:
            for selector in ("selector1", "selector2"):
                try:
                    targets = ctx.dns.lookup(f"{selector}._domainkey.{domain}", "CNAME") or []
                except Exception as exc:
                    ctx.error(f"{type(exc).__name__}: {exc}")
                    continue
                found += [m.group(1).lower() for t in targets if (m := DKIM_TARGET.search(t))]
        return list(dict.fromkeys(found))

    def sharepoint(self, ctx: Context, labels: list[str]) -> None:
        for label in labels:
            for host in (f"{label}.sharepoint.com", f"{label}-my.sharepoint.com"):
                try:
                    if ctx.dns.exists(host):
                        self.add(ctx, "sharepoint", host, Attribution.CONFIRMED,
                                 f"SharePoint/OneDrive host of the confirmed tenant domain {label}.onmicrosoft.com",
                                 f"https://{host}/")
                except Exception as exc:
                    ctx.error(f"{type(exc).__name__}: {exc}")
