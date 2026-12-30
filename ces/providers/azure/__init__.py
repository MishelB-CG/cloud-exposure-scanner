"""Azure provider. The target is a tenant ID or domain; no Azure credentials are needed.

Only azure.gallery uses the operator's own credentials (Azure CLI), and it is skipped without them.
"""
from __future__ import annotations

from ...core.module import Provider
from .acr import Registries
from .attribution import TenantAttribution
from .blob import BlobContainers
from .common import GUID, onmicrosoft_labels
from .devops import DevOpsOrgs
from .dnsnames import DnsNames
from .domains3p import ThirdPartyDomains
from .gallery import CommunityGalleries
from .signin import LABELS, METHODS, has_session, login
from .tenant import TenantInfo
from .users import UserNames
from .web import AppServices
from .website import AzureWebsite


def add_arguments(parser) -> None:
    parser.add_argument("--tenant-id", "-t", help="target Entra tenant ID")
    parser.add_argument("--subscription-id", action="append", default=[], help="target subscription ID (repeatable)")
    parser.add_argument("--login-tenant", help="YOUR tenant to sign in to with --login (not the target's)")
    parser.add_argument("--people", help="file of full names; tried as first.last, flast and other formats")
    parser.add_argument("--usernames", help="file of user names (or full addresses) for azure.users")


def targets(args) -> dict:
    tenant = (args.tenant_id or "").strip().lower()
    subscriptions = [s.strip().lower() for s in args.subscription_id]
    for label, value in [("--tenant-id", tenant)] + [("--subscription-id", s) for s in subscriptions]:
        if value and not GUID.fullmatch(value):
            raise ValueError(f"{label} must be a GUID, got '{value}'")
    args.domain = [d.strip().lower().rstrip(".") for d in args.domain]
    if not (tenant or args.domain or args.keyword):
        raise ValueError("give at least one of --tenant-id, --domain or --keyword")
    args.tenant_id, args.subscription_id = tenant or None, subscriptions
    found = {"tenant_id": tenant, "domains": args.domain, "subscription_ids": subscriptions}
    if not (tenant or args.domain):  # keyword only: the keywords are what a scope file must allow
        found["keywords"] = args.keyword
    return found


PROVIDER = Provider(
    name="azure",
    help="scan for an Azure / Entra tenant",
    add_arguments=add_arguments,
    targets=targets,
    modules=[TenantInfo, ThirdPartyDomains, DnsNames, AzureWebsite, TenantAttribution, AppServices, BlobContainers,
             Registries, DevOpsOrgs, CommunityGalleries, UserNames],
    seeds=lambda args: onmicrosoft_labels(args.domain),
    login=login,
    login_methods=METHODS,
    login_for=("azure.gallery",),
    needs_login=("azure.gallery",),
    login_labels=LABELS,
    has_session=has_session,
)
