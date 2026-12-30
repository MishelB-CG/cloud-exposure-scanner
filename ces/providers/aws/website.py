"""AWS resources referenced by the target's site and DNS."""
from __future__ import annotations

import re

from ...core.context import Context
from ...core.models import Access, Tier
from ...core.webrefs import SECRETS, Reference, Website
from .cognito import probe_pools
from .s3 import S3Buckets

RUNS_CODE = ("api-gateway", "lambda-url")  # a request to these executes the target's code
NOT_ADDRESSES = ("cognito-user-pool", "sqs-queue-url", "ecr-public-alias")
RESOLVE_ONLY = ("database-endpoint", "redshift", "eks-api", "message-broker", "iot-endpoint")  # DNS, no connection
PLAIN_HTTP = ("load-balancer", "beanstalk")  # often served without a matching certificate


class AwsWebsite(Website):
    name = "aws.website"
    cloud = "aws"
    separate = ("cognito-identity-pool",)

    def after(self, ctx: Context, refs: list[Reference]) -> None:
        probe_pools(ctx, refs)

    def check(self, ctx: Context, ref: Reference) -> None:
        if ref.kind in SECRETS:
            self.exposed(ctx, ref)
        elif ref.kind == "s3-bucket":
            self.bucket(ctx, ref)
        elif ref.kind in RESOLVE_ONLY:
            seen = "resolves" if ctx.dns.exists(ref.value) else "does not resolve"
            self.record(ctx, ref, ref.kind, ref.value, f"name {seen}; not connected to", tier=Tier.QUIET)
        elif ref.kind in NOT_ADDRESSES:
            self.record(ctx, ref, ref.kind, ref.value, "identifier in client code (not probed)")
        elif ref.kind in RUNS_CODE and not ctx.allows(Tier.INTRUSIVE):
            self.record(ctx, ref, ref.kind, ref.value, "address found; not requested (that would run code)")
        else:
            self.address(ctx, ref)

    def bucket(self, ctx: Context, ref: Reference) -> None:
        response = ctx.http.head(f"https://s3.amazonaws.com/{ref.value}", key="http:s3")
        if response is not None and response.status_code == 404:
            self.record(ctx, ref, "s3-bucket-missing", ref.value, "referenced bucket does not exist: whoever "
                        "creates it receives this traffic (not attempted)", access=Access.PUBLIC)
        else:
            S3Buckets().check(ctx, ref.value)

    def address(self, ctx: Context, ref: Reference) -> None:
        """One anonymous GET of the root. Nothing in the answer is kept except what it says about exposure."""
        url = f"https://{ref.value}/"
        response = ctx.http.get(url, key="http:website", retries=1)
        if response is None and ref.kind in PLAIN_HTTP:
            url = f"http://{ref.value}/"
            response = ctx.http.get(url, key="http:website", retries=1)
        tier = Tier.INTRUSIVE if ref.kind in RUNS_CODE else Tier.VISIBLE
        if response is None:
            self.record(ctx, ref, ref.kind, ref.value, "does not answer", url=url, tier=tier)
            return
        status, text = response.status_code, response.text[:4000]
        evidence = [f"answers {status}"]
        access = Access.PUBLIC if status == 200 else Access.PRIVATE if status in (401, 403) else Access.EXISTS
        if ref.kind == "api-gateway" and status == 403:
            access = Access.EXISTS
            evidence.append("root only: stages and routes were not tried")
        if ref.kind == "cloudfront":
            server = response.headers.get("server", "")
            if server == "AmazonS3" or response.headers.get("x-amz-bucket-region"):
                evidence.append("origin is an S3 bucket")
            listed = re.search(r"<ListBucketResult[^>]*>\s*<Name>([^<]{3,63})</Name>", text)
            if listed:
                access = Access.PUBLIC
                evidence.append(f"lists its origin bucket '{listed.group(1)}' to anyone")
                S3Buckets().check(ctx, listed.group(1))
            if "<Code>NoSuchBucket</Code>" in text:
                evidence.append("origin bucket does not exist: possible takeover")
        self.record(ctx, ref, ref.kind if ref.kind != "cloudfront" else "cloudfront-distribution", ref.value,
                    ", ".join(evidence), access=access, url=url, tier=tier)
