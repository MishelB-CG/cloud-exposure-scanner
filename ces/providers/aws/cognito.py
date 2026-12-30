"""Guest access of Cognito identity pools named in the target's client code.

Unlike the other checks this leaves something behind: the pool registers a new identity. So every pool
is confirmed by the operator first, with no flag to skip the question. The temporary credentials are
used once, to ask which role they belong to, and are never stored or printed.
"""
from __future__ import annotations

import sys

import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from ...core import prompt
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.webrefs import Reference
from .common import error_code

REFUSED = {"NotAuthorizedException": (Access.PRIVATE, "guest access refused"),
           "ResourceNotFoundException": (Access.EXISTS, "no such identity pool"),
           "InvalidIdentityPoolConfigurationException": (Access.EXISTS, "a guest identity was issued, but the pool "
                                                         "has no usable guest role")}


def client(ctx: Context, service: str, region: str, credentials: dict | None = None):
    """Never signed with the operator's own identity."""
    keys = {"aws_access_key_id": credentials["AccessKeyId"], "aws_secret_access_key": credentials["SecretKey"],
            "aws_session_token": credentials["SessionToken"]} if credentials else {}
    settings = {"retries": {"max_attempts": 2}, "connect_timeout": 10, "read_timeout": 30}
    if not credentials:
        settings["signature_version"] = UNSIGNED
    created = boto3.session.Session().client(service, region_name=region, config=Config(**settings), **keys)

    def wait(**_) -> None:
        ctx.throttle(f"aws:{service}:{region}")

    created.meta.events.register("before-send", wait)
    return created


def confirm(ctx: Context, ref: Reference) -> bool:
    with ctx.asking():
        print(f"\nCognito identity pool {ref.value}\n  referenced by {ref.sources[0]}\n"
              "Probing it requests a guest identity and temporary AWS credentials. That adds an identity to the pool, "
              "which stays there, and is logged by the account that owns it. Confirm only for a pool you are "
              "authorized to test.", file=sys.stderr)
        return prompt.select("Request guest access from this pool?", ["No, skip it", "Yes, probe it"]) == 1


def probe_pools(ctx: Context, refs: list[Reference]) -> None:
    refs = [r for r in refs if not ctx.store.is_done("aws.website", f"cognito:{r.value}")]
    if not refs:
        return
    askable = prompt.interactive() and not getattr(ctx.args, "no_prompt", False)
    for ref in refs:
        if ctx.allows(Tier.INTRUSIVE) and askable and confirm(ctx, ref):
            ctx.map(lambda r: probe(ctx, r), [ref], resume_key=lambda r: f"cognito:{r.value}")
            continue
        why = ("this mode leaves out intrusive checks" if not ctx.allows(Tier.INTRUSIVE)
               else "it needs your confirmation at a terminal" if not askable else "you declined")
        ctx.add(Finding("aws", "cognito-identity-pool", ref.value, access=Access.EXISTS, module="aws.website",
                        attribution=Attribution.UNVERIFIED, tier=Tier.VISIBLE,
                        evidence=f"referenced by {ref.sources[0]}; guest access NOT tested: {why}"))
        ctx.note(f"Cognito guest access of {ref.value} not tested: {why}", important=True)


def probe(ctx: Context, ref: Reference) -> None:
    region = ref.value.split(":")[0]
    details: dict = {}
    account = ""

    def record(access: str, evidence: str, attribution: str = Attribution.UNVERIFIED) -> None:
        ctx.add(Finding("aws", "cognito-identity-pool", ref.value, access=access, attribution=attribution,
                        region=region, tier=Tier.INTRUSIVE, details=details,
                        evidence=f"{evidence}; referenced by {ref.sources[0]}"))

    try:
        cognito = client(ctx, "cognito-identity", region)
        identity = cognito.get_id(IdentityPoolId=ref.value)["IdentityId"]
        details["identity_id_created"] = identity  # so the owner can delete it
        credentials = cognito.get_credentials_for_identity(IdentityId=identity)["Credentials"]
    except ClientError as exc:
        if error_code(exc) not in REFUSED:
            raise
        record(*REFUSED[error_code(exc)])
        return
    evidence = "issues temporary AWS credentials to anyone"
    try:
        caller = client(ctx, "sts", region, credentials).get_caller_identity()
        account, details["role"] = caller["Account"], caller["Arn"]
        evidence += f" as {caller['Arn']}"
    except ClientError as exc:
        evidence += f" (their role could not be read: {error_code(exc)})"
    attribution = (Attribution.UNVERIFIED if not account
                   else Attribution.CONFIRMED if account == ctx.args.account_id else Attribution.MISMATCH)
    record(Access.PUBLIC, f"{evidence}; identity {identity} was created", attribution)
