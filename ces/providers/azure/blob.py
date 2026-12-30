"""Containers that can be listed anonymously. At most one entry is requested and none is kept."""
from __future__ import annotations

import uuid

from ...core.context import Context
from ...core.models import Access, Finding, Tier
from ...core.module import Module
from .common import discovered, nothing_to_check, request

SPECIAL = ["$root", "$web", "$logs"]
CONTAINER_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def valid_container(name: str) -> bool:
    return name in SPECIAL or (3 <= len(name) <= 63 and set(name) <= CONTAINER_CHARS
                               and name[0] != "-" and name[-1] != "-" and "--" not in name)


class BlobContainers(Module):
    name = "azure.blob"
    description = "anonymously listable containers in discovered storage accounts"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        accounts = [f for f in discovered(ctx, "storage-account") if "blob" in f.details["endpoints"]]
        if not accounts:
            nothing_to_check(ctx, "storage accounts with a blob endpoint")
            return
        words = SPECIAL + ctx.seeds + ctx.words("azure_containers", "azure_mutations")
        containers = [c for c in dict.fromkeys(w.lower() for w in words) if valid_container(c)]
        ctx.note("only guessed container names were tried; containers that allow reading blobs but not "
                 "listing cannot be told apart from missing ones")

        open_accounts: list[Finding] = []

        def precheck(account: Finding) -> None:
            # Without x-ms-version the service says outright when anonymous access is off (409).
            response = self.listing(ctx, account.resource, f"zz-{uuid.uuid4().hex[:16]}")
            code = response.headers.get("x-ms-error-code", "")
            if code == "PublicAccessNotPermitted" or response.status_code == 401:
                return
            if response.status_code == 403:
                ctx.note(f"{account.resource}: blob endpoint refuses us ({code or 403}); containers not checked")
                return
            if response.status_code != 404:
                raise RuntimeError(f"unexpected blob status {response.status_code} ({code})")
            open_accounts.append(account)

        for account in accounts:  # not resumable: the answer decides what runs next
            try:
                precheck(account)
            except Exception as exc:
                ctx.error(f"{type(exc).__name__}: {exc}")
                ctx.note(f"{account.resource}: containers not checked")
        jobs = [(a, c) for a in open_accounts for c in containers]
        ctx.debug(f"testing {len(jobs)} containers in {len(open_accounts)} account(s) "
                f"({len(accounts) - len(open_accounts)} skipped)")
        ctx.map(lambda job: self.check(ctx, *job), jobs, resume_key=lambda j: f"{j[0].resource}/{j[1]}")

    def listing(self, ctx: Context, account: str, container: str):
        return request(ctx, "GET", f"https://{account}.blob.core.windows.net/{container}",
                       params={"restype": "container", "comp": "list", "maxresults": "1"}, key="http:blob")

    def check(self, ctx: Context, account: Finding, container: str) -> None:
        response = self.listing(ctx, account.resource, container)
        if response.status_code in (400, 404, 409):
            return
        if response.status_code != 200:
            raise RuntimeError(f"unexpected blob status {response.status_code}")
        ctx.add(Finding("azure", "blob-container", f"{account.resource}/{container}", access=Access.PUBLIC,
                        attribution=account.attribution, evidence=f"anonymous listing allowed; account: {account.evidence}",
                        url=f"https://{account.resource}.blob.core.windows.net/{container}?restype=container&comp=list",
                        tier=Tier.VISIBLE))
