"""Whether user names exist, via GetCredentialType. No password is ever sent."""
from __future__ import annotations

import time
import uuid
from pathlib import Path

from ...core import people
from ...core.context import Context, ModuleAbort
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import LOGIN, ONMICROSOFT, discovered, request, tenants

COMMON = ("admin", "administrator", "info", "it", "support", "helpdesk", "security", "dev", "devops", "test",
          "hr", "finance", "sales", "contact", "office", "backup", "sync", "svc", "service", "noreply", "globaladmin",
          "breakglass", "scanner")
KEY = "http:login-users"
MAX_THROTTLED = 20
BACKOFF = (10, 30, 90)  # seconds to wait before asking again when throttled
EXISTS, ELSEWHERE, MISSING = (0, 6), 5, 1  # IfExistsResult


class UserNames(Module):
    name = "azure.users"
    description = "which candidate user names exist in the target's domains (GetCredentialType)"
    tiers = frozenset({Tier.INTRUSIVE})

    def run(self, ctx: Context) -> None:
        known = tenants(ctx)
        found = [f.resource for f in discovered(ctx, "tenant-domain") if f.attribution == Attribution.CONFIRMED]
        domains = list(dict.fromkeys(ctx.args.domain + [d for d in found if d.endswith(ONMICROSOFT)]))
        names = self.candidates(ctx)
        explicit = [n for n in names if "@" in n]
        if not domains:
            ctx.note("needs --domain (or an onmicrosoft.com domain confirmed by azure.tenant)")
            return
        self.throttled, self.resume_at = 0, 0.0
        jobs = []
        for domain in domains:
            tenant = ctx.state["azure.domains"].get(domain) or (next(iter(known), "") if domain in found else "")
            if not tenant:
                ctx.note(f"{domain}: not a domain of a known tenant; users not checked")
                continue
            try:
                control = self.ask(ctx, f"zz{uuid.uuid4().hex[:18]}@{domain}")
            except ModuleAbort:
                raise
            except Exception as exc:
                ctx.error(f"{type(exc).__name__}: {exc}")
                reason = "Microsoft is throttling your IP address; try again later or from another one" \
                    if "throttled" in str(exc) else f"the control request failed ({exc})"
                ctx.note(f"{domain}: users not checked: {reason}", important=True)
                continue
            if control != MISSING:
                ctx.note(f"{domain}: a random name is not reported missing (IfExistsResult {control}; federated or "
                         "enumeration protection), so user names cannot be told apart")
                continue
            local = [n for n in names if "@" not in n]
            jobs += [f"{n}@{domain}" for n in local] + [n for n in explicit if n.endswith(f"@{domain}")]
        skipped = [n for n in explicit if n.split("@")[1] not in domains]
        if skipped:
            ctx.note(f"{len(skipped)} address(es) outside the target domains were not sent")
        jobs = list(dict.fromkeys(jobs))
        try:
            ctx.map(lambda user: self.check(ctx, user), jobs)
        except ModuleAbort:  # only throttling raises it
            left = sum(not ctx.store.is_done(self.name, user) for user in jobs)
            raise ModuleAbort(f"{left} of {len(jobs)} user names, because GetCredentialType keeps throttling "
                              "(run again later with --resume)") from None
        if self.throttled:
            ctx.note(f"{self.throttled} request(s) throttled: those names are unknown, not absent; "
                     "lower --rate and use --resume")

    def candidates(self, ctx: Context) -> list[str]:
        names = list(COMMON) + ctx.wordlists.load("iam_users_iamfinder", extra=False)
        if ctx.args.usernames:
            lines = Path(ctx.args.usernames).read_text(encoding="utf-8", errors="replace").splitlines()
            names = [line.strip() for line in lines if line.strip()] + names
        names = people.usernames(getattr(ctx.args, "people", None)) + names
        return list(dict.fromkeys(n.lower() for n in names if " " not in n and n.count("@") <= 1))

    def ask(self, ctx: Context, username: str) -> int:
        for delay in (*BACKOFF, None):
            self.pause(ctx, self.resume_at - time.monotonic())  # another worker may have been told to wait
            response = request(ctx, "POST", f"{LOGIN}/common/GetCredentialType",
                               json={"username": username, "isOtherIdpSupported": True}, key=KEY)
            if response.status_code != 200:
                raise RuntimeError(f"unexpected GetCredentialType status {response.status_code}")
            data = response.json()
            if data.get("ThrottleStatus", 0) == 0 or delay is None or self.throttled:
                break  # once names are being lost, stop waiting for each of them
            self.resume_at = max(self.resume_at, time.monotonic() + delay)
            ctx.console.waiting("Microsoft is throttling", delay)
        if data.get("ThrottleStatus", 0) != 0:
            self.throttled += 1
            if self.throttled >= MAX_THROTTLED:
                raise ModuleAbort("GetCredentialType keeps throttling; remaining names are unknown")
            raise RuntimeError("GetCredentialType throttled: result unknown")
        result = data.get("IfExistsResult")
        if result not in (*EXISTS, ELSEWHERE, MISSING):
            raise RuntimeError(f"GetCredentialType gave no usable answer (IfExistsResult {result})")
        return result

    @staticmethod
    def pause(ctx: Context, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            ctx.control.checkpoint()  # keeps skip and stop working while waiting
            time.sleep(min(left, 0.5))

    def check(self, ctx: Context, user: str) -> None:
        result = self.ask(ctx, user)
        if result == MISSING:
            return
        attribution, evidence = Attribution.CONFIRMED, "sign-in service reports the account exists in this domain"
        if result == ELSEWHERE:
            attribution, evidence = Attribution.PROBABLE, "account exists only at another identity provider " \
                                                          "(e.g. a personal Microsoft account) with this address"
        ctx.add(Finding("azure", "entra-user", user, access=Access.EXISTS, attribution=attribution,
                        evidence=evidence, tier=Tier.INTRUSIVE, details={"if_exists_result": result}))
