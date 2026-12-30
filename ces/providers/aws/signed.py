"""Buckets that refuse anonymous users but open to any signed-in AWS principal."""
from __future__ import annotations

import dataclasses

from botocore.exceptions import BotoCoreError, ClientError

from ...core.context import Context
from ...core.models import Access, Attribution, Tier
from ...core.module import Module
from ...core.webrefs import Reference, carries_name
from .common import aws, error_code
from .s3 import DECOY_OWNER

_REFUSED = ("AccessDenied", "AllAccessDisabled", "NoSuchBucket")


class SignedS3(Module):
    name = "aws.s3-signed"
    description = "private buckets listable by any signed-in AWS account (reveals you)"
    tiers = frozenset({Tier.INTRUSIVE})

    def run(self, ctx: Context) -> None:
        buckets = [f for f in ctx.store.findings() if f.provider == "aws" and f.service == "s3-bucket"
                   and f.access == Access.PRIVATE and f.attribution != Attribution.MISMATCH
                   # never your identity against a generic word match that is probably someone else's
                   and (f.attribution != Attribution.UNVERIFIED
                        or carries_name(Reference("aws", "s3-bucket", f.resource), ctx.seeds))]
        if not buckets:
            ctx.note("no private bucket attributed to or named like the target to check")
            return
        session = aws(ctx)
        try:  # your own buckets would look open to you
            own = {b["Name"] for b in session.client("s3", "us-east-1").list_buckets()["Buckets"]}
        except (BotoCoreError, ClientError):
            own = set()
            ctx.note("could not list your own buckets: results for buckets you own would be overstated")
        ctx.warn(f"listing {len(buckets)} private bucket(s) with YOUR AWS identity; owners can log it")
        by_name = {f.resource: f for f in buckets if f.resource not in own}

        def check(name: str) -> None:
            finding = by_name[name]
            client = session.client("s3", finding.region or "us-east-1")

            def listable(owner: str | None = None) -> bool:
                extra = {"ExpectedBucketOwner": owner} if owner else {}
                try:
                    client.list_objects_v2(Bucket=name, MaxKeys=0, **extra)
                    return True
                except ClientError as exc:
                    if error_code(exc) in _REFUSED:
                        return False
                    raise

            if not listable():
                return
            attribution = finding.attribution
            if not listable(DECOY_OWNER):  # the header is enforced, so it says who owns the bucket
                attribution = Attribution.CONFIRMED if listable(ctx.args.account_id) else Attribution.MISMATCH
            ctx.add(dataclasses.replace(finding, access=Access.AUTHENTICATED, attribution=attribution,
                                        tier=Tier.INTRUSIVE, module=self.name,
                                        evidence=f"any signed-in AWS principal can list it; {finding.evidence}"))

        ctx.map(check, list(by_name))
