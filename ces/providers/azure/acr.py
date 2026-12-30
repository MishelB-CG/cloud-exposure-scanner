"""Anonymous access to the repository catalog of discovered container registries. No image is pulled."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Finding, Tier
from ...core.module import Module
from .common import discovered, nothing_to_check, request


class Registries(Module):
    name = "azure.acr"
    description = "anonymous catalog access on discovered container registries"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        items = discovered(ctx, "container-registry")
        if not items:
            nothing_to_check(ctx, "container registries")
            return
        ctx.map(lambda item: self.check(ctx, item), items, resume_key=lambda f: f.key)

    def check(self, ctx: Context, item: Finding) -> None:
        host = item.resource
        token = request(ctx, "GET", f"https://{host}/oauth2/token",
                        params={"service": host, "scope": "registry:catalog:*"})
        if token.status_code in (401, 403):
            item.access, seen = Access.PRIVATE, "no anonymous token"
        elif token.status_code == 200:
            bearer = token.json().get("access_token", "")
            catalog = request(ctx, "GET", f"https://{host}/v2/_catalog", params={"n": "1"},
                              headers={"Authorization": f"Bearer {bearer}"})
            if catalog.status_code == 200:
                item.access, seen = Access.PUBLIC, "anonymous catalog listing allowed"
            elif catalog.status_code in (401, 403):
                seen = "anonymous token issued but catalog refused (anonymous pull may be enabled)"
            else:
                raise RuntimeError(f"unexpected catalog status {catalog.status_code}")
        else:
            raise RuntimeError(f"unexpected registry token status {token.status_code}")
        item.evidence = f"{item.evidence}; {seen}"
        ctx.add(item)
