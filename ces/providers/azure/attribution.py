"""Owner tenant of discovered resources, read from the anonymous authentication challenge."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Finding, Tier
from ...core.module import Module
from .common import discovered, judge, nothing_to_check, request, tenant_in, tenants

STORAGE_VERSION = "2023-11-03"  # recent enough for every storage service to send a bearer challenge
# endpoint -> an account-level operation, which is never anonymous
STORAGE_PROBES = {"blob": "?comp=list", "dfs": "?resource=account", "queue": "?comp=list", "table": "Tables",
                  "file": "?comp=list"}


class TenantAttribution(Module):
    name = "azure.attribution"
    description = "owner tenant of storage accounts and key vaults from their 401 challenge"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        items = discovered(ctx, "storage-account", "key-vault")
        if not items:
            nothing_to_check(ctx, "storage accounts or key vaults")
            return
        if not tenants(ctx):
            ctx.note("no target tenant known (give --tenant-id or --domain): owners are recorded but not compared")
        ctx.note("only storage accounts and key vaults reveal their tenant; other services stay 'unverified'")
        ctx.map(lambda item: self.check(ctx, item), items, resume_key=lambda f: f.key)

    def check(self, ctx: Context, item: Finding) -> None:
        if item.service == "key-vault":
            url, headers, source = f"https://{item.resource}/secrets?api-version=7.4", {}, "Key Vault challenge"
        else:
            endpoints = item.details["endpoints"]
            service = next(s for s in STORAGE_PROBES if s in endpoints)
            url = f"https://{item.resource}.{service}.core.windows.net/{STORAGE_PROBES[service]}"
            headers, source = {"x-ms-version": STORAGE_VERSION}, "storage challenge"
        response = request(ctx, "GET", url, headers=headers)
        tenant = tenant_in(response.headers.get("www-authenticate", ""))
        if not tenant:
            ctx.note(f"{item.resource}: no tenant in the answer (status {response.status_code}), "
                     "possibly network rules; left unverified")
            return
        item.attribution, item.evidence = judge(ctx, tenant, source)
        item.details["tenant_id"] = tenant
        if item.service == "key-vault":
            item.access = Access.PRIVATE
        ctx.add(item)
