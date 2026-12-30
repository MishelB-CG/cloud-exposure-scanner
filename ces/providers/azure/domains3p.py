"""Tenant-to-domain lookup in an outside service (azmap.dev), as used by bbot's azure_tenant module."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import add_seeds, onmicrosoft_labels, request, tenants

API = "https://azmap.dev/api/tenant"


class ThirdPartyDomains(Module):
    name = "azure.domains-3p"
    description = "other domains of the tenant, asked from azmap.dev (sends the domain to a third party)"
    tiers = frozenset({Tier.THIRDPARTY})

    def run(self, ctx: Context) -> None:
        if not ctx.args.domain:
            ctx.note("needs --domain: azmap.dev is queried by domain")
            return
        known = tenants(ctx)
        for domain in ctx.args.domain:
            response = request(ctx, "GET", API, params={"domain": domain, "extract": "true"}, key="http:azmap")
            if response.status_code != 200:
                ctx.note(f"azmap.dev did not answer for {domain} (status {response.status_code})")
                continue
            data = response.json()
            others = [str(d).lower() for d in data.get("email_domains") or []]
            if not others:
                ctx.note(f"azmap.dev returned no domains for {domain}; this does not mean there are none")
                continue
            tenant = str(data.get("tenant_id") or "").lower()
            if tenant and known and tenant not in known:
                attribution, evidence = Attribution.MISMATCH, f"azmap.dev places it in another tenant, {tenant}"
            else:
                attribution, evidence = Attribution.PROBABLE, f"azmap.dev lists it in the tenant of {domain}"
                add_seeds(ctx, onmicrosoft_labels(others))
            for other in others:
                if other not in ctx.args.domain:
                    ctx.add(Finding("azure", "tenant-domain", other, access=Access.EXISTS, attribution=attribution,
                                    evidence=evidence, tier=Tier.THIRDPARTY))
