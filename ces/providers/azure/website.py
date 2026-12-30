"""Azure resources referenced by the target's site and DNS. Storage accounts and apps found here
are then examined by azure.attribution, azure.web and azure.blob like guessed ones."""
from __future__ import annotations

from ...core.context import Context
from ...core.webrefs import Reference, Website
from .dnsnames import DnsNames


class AzureWebsite(Website):
    name = "azure.website"
    cloud = "azure"

    def check(self, ctx: Context, ref: Reference) -> None:
        if ref.kind == "storage-account":
            DnsNames().check(ctx, "storage-account", "", ref.value)
        elif ref.kind == "app-service":
            DnsNames().check(ctx, "app-service", "azurewebsites.net", ref.value)
        else:
            self.record(ctx, ref, ref.kind, ref.value, "address found", url=f"https://{ref.value}/")
