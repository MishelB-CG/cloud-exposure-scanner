"""S3 bucket discovery by name, with an anonymous ownership test for listable buckets.

Only HEAD and a zero-key listing are sent: object names and contents are never read.

A HEAD hit is not proof: for account-regional names (...-an) S3 answers 403 or 301 even when no
bucket exists. The anonymous GET does tell them apart (NoSuchBucket), so it confirms every hit.
"""
from __future__ import annotations

from ... import seeds
from ...seeds import NORMAL
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import public_regions

DECOY_OWNER = "000000000000"


def candidates(ctx: Context, regions: list[str]) -> list[str]:
    account = ctx.args.account_id
    mutations = ctx.words("mutations", "s3_bucket_names")
    names: dict[str, None] = {}

    def keep(name: str) -> None:
        if seeds.s3_bucket(name):
            names.setdefault(name, None)

    # 1. names AWS services and tools derive from the account ID
    for template in ctx.wordlists.load("s3_account_templates", extra=False):
        for region in regions:
            keep(template.replace("[ACCOUNT]", account).replace("[REGION]", region))
    keep(account)
    for name in seeds.domain_names(getattr(ctx.args, "domain", [])):
        keep(name)
    # 2. account-regional namespace: <prefix>-<account>-<region>-an can only be created by the account
    prefixes = list(dict.fromkeys(ctx.seeds + ctx.words("mutations")))
    for prefix in prefixes:
        for region in regions:
            keep(f"{prefix}-{account}-{region}-an")
    # 3. keyword permutations, and keywords or common words next to the account ID
    for name in seeds.permute(ctx.seeds, mutations, seeds.s3_bucket, level=ctx.level):
        keep(name)
    for word in list(dict.fromkeys(ctx.seeds + ctx.words("mutations"))):
        keep(f"{word}-{account}")
        keep(f"{account}-{word}")
    return list(names)


class S3Buckets(Module):
    name = "aws.s3"
    description = "S3 buckets by account-derived and keyword names, with ownership check"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        regions = public_regions(ctx, NORMAL)
        items = candidates(ctx, regions)
        if not ctx.seeds:
            ctx.note("no --keyword or --domain given: only account-derived bucket names were tried")
        ctx.note("a private bucket's owner cannot be verified from outside; matches by name stay 'unverified'")
        ctx.debug(f"testing {len(items)} bucket names")
        ctx.map(lambda name: self.check(ctx, name), items)

    def check(self, ctx: Context, name: str) -> None:
        response = ctx.http.head(f"https://s3.amazonaws.com/{name}", key="http:s3")
        if response is None or response.status_code in (429, 500, 502, 503, 504):
            raise RuntimeError("S3 did not answer (throttled or unreachable)")
        if response.status_code == 404:
            return
        if response.status_code not in (200, 301, 307, 400, 403):
            raise RuntimeError(f"unexpected S3 status {response.status_code}")
        region = response.headers.get("x-amz-bucket-region", "")
        host = f"s3.{region}.amazonaws.com" if region else "s3.amazonaws.com"
        url = f"https://{host}/{name}"

        def listing(owner: str | None = None) -> int:
            headers = {"x-amz-expected-bucket-owner": owner} if owner else {}
            answer = ctx.http.get(url, params={"list-type": "2", "max-keys": "0"}, headers=headers, key="http:s3")
            return answer.status_code if answer is not None else 0

        status = listing()
        if status == 404:
            return
        if status not in (200, 403):
            raise RuntimeError(f"could not confirm bucket {name} (status {status})")
        listable = status == 200
        account = ctx.args.account_id
        attribution, evidence = Attribution.UNVERIFIED, "name match only"
        if name.endswith("-an") and f"-{account}-" in name:
            attribution, evidence = Attribution.CONFIRMED, "account-regional namespace name of this account"
        elif account in name:
            attribution, evidence = Attribution.PROBABLE, "name contains the account ID (names can be squatted)"
        if listable:
            # The decoy proves the header is enforced; without it a 200 would mean nothing.
            as_target, as_decoy = listing(account), listing(DECOY_OWNER)
            if as_decoy == 403 and as_target == 200:
                attribution, evidence = Attribution.CONFIRMED, "bucket accepts the account as expected owner"
            elif as_decoy == 403 and as_target == 403:
                attribution, evidence = Attribution.MISMATCH, "bucket rejects the account as expected owner"
        ctx.add(Finding("aws", "s3-bucket", name, access=Access.PUBLIC if listable else Access.PRIVATE,
                        attribution=attribution, evidence=("anonymous listing allowed; " if listable else "") + evidence,
                        region=region, url=url, tier=Tier.VISIBLE))
