"""Azure resources referenced by the target's site and DNS. Storage accounts and apps found here
are then examined by azure.attribution, azure.web and azure.blob like guessed ones."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Tier
from ...core.webrefs import SECRETS, Reference, Website
from .dnsnames import DnsNames


class AzureWebsite(Website):
    name = "azure.website"
    cloud = "azure"

    def check(self, ctx: Context, ref: Reference) -> None:
        if ref.kind in SECRETS:
            self.exposed(ctx, ref)
            return
        host = {"storage-account": f"{ref.value}.blob.core.windows.net",
                "app-service": f"{ref.value}.azurewebsites.net"}.get(ref.kind, ref.value)
        if not ctx.dns.exists(host):
            # a storage account may have only other endpoints than blob
            if ref.kind != "storage-account" or not ctx.dns.exists(f"{ref.value}.file.core.windows.net"):
                self.record(ctx, ref, "dangling-reference", host, "referenced but does not resolve: the resource is "
                            "gone and its name may be claimable (not attempted)", tier=Tier.QUIET)
                return
        if ref.kind == "storage-account":
            DnsNames().check(ctx, ref.kind, "", ref.value)
        elif ref.kind == "app-service":
            DnsNames().check(ctx, ref.kind, "azurewebsites.net", ref.value)
        elif ref.kind == "app-service-host":  # default host names with a random part
            self.record(ctx, ref, "app-service-scm" if ".scm." in host else "app-service", host, "DNS resolves",
                        url=f"https://{host}/", tier=Tier.QUIET)
        else:
            self.record(ctx, ref, ref.kind, ref.value, "DNS resolves", url=f"https://{ref.value}/", tier=Tier.QUIET)
