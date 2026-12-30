"""Community image galleries, listed through Azure Resource Graph in the operator's own session.

Community galleries carry no tenant ID, so a match on the publisher's own domain is at most 'probable'.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from urllib.parse import urlsplit

from ...core.context import Context, ModuleAbort
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import ARM, request

QUERY = "communitygalleryresources | where type =~ 'microsoft.compute/locations/communitygalleries'"


def operator_token() -> str:
    """ARM token of the OPERATOR: AZURE_ACCESS_TOKEN, else the Azure CLI session. '' if neither."""
    if os.environ.get("AZURE_ACCESS_TOKEN"):
        return os.environ["AZURE_ACCESS_TOKEN"]
    az = shutil.which("az")
    if not az:
        return ""
    try:
        done = subprocess.run([az, "account", "get-access-token", "--resource", f"{ARM}/", "--query", "accessToken",
                               "-o", "tsv"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def under(host: str, domains) -> str:
    return next((d for d in domains if host == d or host.endswith("." + d)), "")


class CommunityGalleries(Module):
    name = "azure.gallery"
    description = "public community image galleries published under the target's domain or name"

    def run(self, ctx: Context) -> None:
        token = getattr(ctx.args, "azure_token", None) or operator_token()
        if not token:
            raise ModuleAbort("no Azure credentials of your own (use --login, 'az login' or AZURE_ACCESS_TOKEN)")
        keywords = [s.replace("-", "") for s in ctx.seeds if len(s) >= 4]
        found: dict[str, dict] = {}
        options: dict = {"$top": 1000}
        while True:
            response = request(ctx, "POST", f"{ARM}/providers/Microsoft.ResourceGraph/resources",
                               params={"api-version": "2021-03-01"}, json={"query": QUERY, "options": options},
                               headers={"Authorization": f"Bearer {token}"}, key="http:resource-graph")
            if response.status_code != 200:
                raise ModuleAbort(f"Resource Graph query refused (status {response.status_code})")
            page = response.json()
            for row in page.get("data", []):
                self.match(ctx, row, keywords, found)
            if not page.get("$skipToken"):
                break
            options = {"$top": 1000, "$skipToken": page["$skipToken"]}
        for name, item in found.items():
            ctx.add(Finding("azure", "community-gallery", name, access=Access.AUTHENTICATED,
                            attribution=item["attribution"], evidence=item["evidence"], tier=Tier.QUIET,
                            details={**item["metadata"], "locations": sorted(item["locations"])}))

    def match(self, ctx: Context, row: dict, keywords: list, found: dict) -> None:
        name = row.get("name", "")
        metadata = (row.get("properties") or {}).get("communityMetadata") or {}
        website = str(metadata.get("publisherUri") or "")
        website = urlsplit(website if "//" in website else f"//{website}").hostname or ""
        contact = str(metadata.get("publisherContact") or "").lower().rpartition("@")[2]
        prefix = str(metadata.get("publicNamePrefix") or name).lower().replace("-", "")
        domain = under(website, ctx.args.domain) or under(contact, ctx.args.domain)
        if domain:
            attribution, evidence = Attribution.PROBABLE, f"publisher website or contact is under {domain}"
        elif any(k in prefix for k in keywords):
            attribution, evidence = Attribution.UNVERIFIED, "gallery prefix matches a keyword only"
        else:
            return
        item = found.setdefault(name, {"attribution": attribution, "evidence": evidence, "metadata": metadata,
                                       "locations": set()})
        item["locations"].add(row.get("location", ""))
