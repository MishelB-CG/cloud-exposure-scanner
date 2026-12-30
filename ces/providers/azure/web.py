"""Anonymous HTTP status of discovered App Service apps. HEAD only, redirects not followed."""
from __future__ import annotations

from urllib.parse import urlsplit

from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import discovered, nothing_to_check, tenant_in, tenants


class AppServices(Module):
    name = "azure.web"
    description = "whether discovered App Service apps answer anonymously"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        items = discovered(ctx, "app-service", "app-service-slot")
        if not items:
            nothing_to_check(ctx, "App Service apps")
            return
        tenants(ctx)
        ctx.map(lambda item: self.check(ctx, item), items, resume_key=lambda f: f.key)

    def check(self, ctx: Context, item: Finding) -> None:
        response = ctx.http.head(f"https://{item.resource}/", key="http:azure")
        if response is None:
            raise RuntimeError(f"no answer from {item.resource}")
        status = response.status_code
        location = response.headers.get("location", "")
        sign_in = tenant_in(location)
        if sign_in or "/.auth/login" in location or status in (401, 403):
            item.access, seen = Access.PRIVATE, f"anonymous request refused or sent to sign-in (HTTP {status})"
        elif 300 <= status < 400 and urlsplit(location).hostname not in (None, item.resource):
            seen = f"redirects to another host (HTTP {status}), possibly its sign-in"
        elif status < 400:
            item.access, seen = Access.PUBLIC, f"answers anonymously (HTTP {status})"
        else:
            seen = f"HTTP {status}"
        item.details["status"] = status
        if sign_in:  # an app can require sign-in to any tenant, so this is never proof
            item.details["sign_in_tenant"] = sign_in
            seen += f"; sign-in tenant {sign_in}"
            if sign_in in tenants(ctx):
                item.attribution = Attribution.PROBABLE
        item.evidence = f"{item.evidence}; {seen}"
        ctx.add(item)
