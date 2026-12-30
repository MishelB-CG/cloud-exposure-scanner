"""Tenant resolution, attribution and request helpers shared by the Azure modules."""
from __future__ import annotations

import re

from ...core.context import Context
from ...core.models import Attribution, Finding, Tier

LOGIN = "https://login.microsoftonline.com"
ARM = "https://management.azure.com"
GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
ONMICROSOFT = ".onmicrosoft.com"
_AUTHORITY = re.compile(rf"login\.(?:microsoftonline\.com|windows\.net|microsoft\.com)(?:/|%2F)({GUID.pattern})", re.I)


def onmicrosoft_labels(domains) -> list[str]:
    return [d[: -len(ONMICROSOFT)].lower() for d in domains if d.lower().endswith(ONMICROSOFT)]


def add_seeds(ctx: Context, names) -> None:
    ctx.seeds.extend(n for n in dict.fromkeys(names) if n and n not in ctx.seeds)


def request(ctx: Context, method: str, url: str, key: str = "http:azure", **kwargs):
    """A response that can be trusted: unreachable and throttled are errors, never 'absent'."""
    response = ctx.http.request(method, url, key=key, **kwargs)
    if response is None:
        raise RuntimeError(f"no answer from {url.split('?')[0]}")
    if response.status_code == 429 or response.status_code >= 500:
        raise RuntimeError(f"status {response.status_code} from {url.split('?')[0]}")
    return response


def tenant_in(value: str) -> str:
    """Tenant ID named in an auth challenge or sign-in redirect, or ''."""
    match = _AUTHORITY.search(value or "")
    return match.group(1).lower() if match else ""


def openid_tenant(ctx: Context, name: str) -> str | None:
    """Tenant ID of a domain (or of a tenant ID, to prove it exists); None if there is none."""
    response = request(ctx, "GET", f"{LOGIN}/{name}/.well-known/openid-configuration", key="http:login")
    if response.status_code == 200:
        found = GUID.search(str(response.json().get("token_endpoint", "")).lower())
        if not found:
            raise RuntimeError(f"no tenant ID in the OpenID configuration of {name}")
        return found.group(0)
    if response.status_code in (400, 404) and "invalid_tenant" in response.text:
        return None
    raise RuntimeError(f"unexpected OpenID configuration status {response.status_code} for {name}")


def subscription_tenant(ctx: Context, subscription: str) -> str | None:
    response = request(ctx, "GET", f"{ARM}/subscriptions/{subscription}", params={"api-version": "2020-01-01"},
                       key="http:arm")
    if response.status_code == 404:
        return None
    tenant = tenant_in(response.headers.get("www-authenticate", ""))
    if response.status_code != 401 or not tenant:
        raise RuntimeError(f"no tenant in the answer for subscription {subscription} ({response.status_code})")
    return tenant


def tenants(ctx: Context) -> dict:
    """{tenant ID: how we know it is the target's}. Resolved once per run."""
    if "azure.tenants" in ctx.state:
        return ctx.state["azure.tenants"]
    found: dict[str, str] = {}
    domains: dict[str, str] = {}
    subscriptions: dict[str, str] = {}
    if ctx.args.tenant_id:
        found[ctx.args.tenant_id] = "given with --tenant-id"
    for kind, names, resolve, store in (("domain", ctx.args.domain, openid_tenant, domains),
                                        ("subscription", ctx.args.subscription_id, subscription_tenant, subscriptions)):
        for name in names:
            try:
                tenant = resolve(ctx, name)
            except Exception as exc:
                ctx.error(f"{type(exc).__name__}: {exc}")
                ctx.note(f"tenant of {kind} {name} could not be determined")
                continue
            if not tenant:
                ctx.note(f"{kind} {name} does not exist in Azure")
                continue
            store[name] = tenant
            found.setdefault(tenant, f"tenant of {kind} {name}")
    if len(found) > 1:
        ctx.note(f"the target identifiers belong to {len(found)} different tenants ({', '.join(found)}); "
                 "all are treated as the target")
    ctx.state.update({"azure.tenants": found, "azure.domains": domains, "azure.subscriptions": subscriptions})
    return found


def judge(ctx: Context, tenant: str, source: str) -> tuple[str, str]:
    """Attribution of a resource that the provider says belongs to `tenant`."""
    known = tenants(ctx)
    if not known:
        return Attribution.UNVERIFIED, f"{source} names tenant {tenant}; no target tenant to compare with"
    if tenant in known:
        return Attribution.CONFIRMED, f"{source} names the target tenant {tenant}"
    return Attribution.MISMATCH, f"{source} names another tenant, {tenant}"


def discovered(ctx: Context, *services: str) -> list[Finding]:
    """Azure findings of these services not proven to be someone else's (kept in the store, so --resume works)."""
    return [f for f in ctx.store.findings()
            if f.provider == "azure" and f.service in services and f.attribution != Attribution.MISMATCH]


def nothing_to_check(ctx: Context, what: str) -> None:
    hint = "" if ctx.allows(Tier.QUIET) else (" (a mode without 'quiet' does not run it; use -m standard, "
                                              "or --resume after a quiet run)")
    ctx.note(f"no {what} discovered by azure.dns, so none checked{hint}")
