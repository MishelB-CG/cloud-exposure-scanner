"""IAM principal enumeration.

AWS validates principals when a resource policy is saved. We save a Deny statement naming the
candidate on a temporary SQS queue in the OPERATOR account: it is accepted only if the principal
exists. Nothing is sent to, or logged in, the target account.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from botocore.exceptions import ClientError

from ... import seeds
from ...core import people
from ...core.context import Context, ModuleAbort
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .account_search import RECORD, delete_role, leftover_roles, restore
from .common import aws, error_code

PREFIX = "ces-probe-"
REGION = "us-east-1"
_name = seeds.validator(r"[A-Za-z0-9+=,.@_\-]+", 1, 64)


class Prober:
    def __init__(self, ctx: Context):
        session = aws(ctx)
        self.sqs = session.client("sqs", REGION)
        queue = PREFIX + uuid.uuid4().hex[:12]
        try:
            self.url = self.sqs.create_queue(QueueName=queue, tags={"created-by": "cloud-exposure-scanner"})["QueueUrl"]
        except ClientError as exc:
            raise ModuleAbort(f"cannot create the probe queue in your account: {exc}") from exc
        self.arn = f"arn:aws:sqs:{REGION}:{session.operator}:{queue}"

    def exists(self, principal: str) -> bool:
        policy = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Deny", "Principal": {"AWS": principal}, "Action": "sqs:SendMessage", "Resource": self.arn}]}
        try:
            self.sqs.set_queue_attributes(QueueUrl=self.url, Attributes={"Policy": json.dumps(policy)})
        except ClientError as exc:
            if error_code(exc).endswith("InvalidAttributeValue") and "Policy" in str(exc):
                return False
            raise
        return True

    def close(self) -> None:
        self.sqs.delete_queue(QueueUrl=self.url)


def candidates(ctx: Context) -> list[tuple[str, str]]:
    """(kind, path) pairs, most likely hits first. kind is 'role' or 'user'."""
    out: dict[tuple[str, str], None] = {}
    for path in ctx.words("iam_service_linked"):
        out[("role", path)] = None
    for entry in ctx.wordlists.load("iam_principals", extra=False):
        kind, _, path = entry.partition("/")
        if kind in ("role", "user") and path:
            out[(kind, path)] = None
    for name in people.usernames(getattr(ctx.args, "people", None)):
        out[("user", name)] = None
    for seed in ctx.seeds:  # the console's default names for Cognito identity pool roles
        for pool in dict.fromkeys((seed, seed.capitalize(), f"{seed}IdentityPool", f"{seed}_identity_pool")):
            for role in (f"Cognito_{pool}Unauth_Role", f"Cognito_{pool}Auth_Role"):
                if _name(role):
                    out[("role", role)] = None
    mutations = ctx.words("mutations")
    for name in seeds.permute(ctx.seeds, mutations, _name, separators=("-", "_", ""), level=ctx.level):
        out[("role", name)] = None
        out[("user", name)] = None
    for kind, lists in (("role", ("iam_roles_iamfinder", "iam_roles_pacu")),
                        ("user", ("iam_users_iamfinder", "iam_users_pacu"))):
        for name in ctx.words(*lists):
            if _name(name):
                out[(kind, name)] = None
    # IAM names cannot contain ':' and the like. AWS still accepts special principals such as
    # role/aws:ec2-instance in every account, which would read as a hit everywhere.
    return [(kind, path) for kind, path in out if _name(path.rsplit("/", 1)[-1])]


class IamPrincipals(Module):
    name = "aws.iam"
    description = "which IAM roles and users exist, including service-linked roles (services in use)"
    tiers = frozenset({Tier.QUIET})

    def run(self, ctx: Context) -> None:
        account = ctx.args.account_id
        items = candidates(ctx)
        prober = Prober(ctx)
        try:
            # Controls: without them a broken probe would look like "everything" or "nothing" exists.
            if not prober.exists(f"arn:aws:iam::{account}:root"):
                raise ModuleAbort("control failed: the account root was rejected. Is the account ID correct?")
            if prober.exists(f"arn:aws:iam::{account}:role/{PREFIX}{uuid.uuid4().hex}"):
                raise ModuleAbort("control failed: a made-up role was accepted")
            ctx.debug(f"testing {len(items)} principal names")

            def check(item):
                kind, path = item
                arn = f"arn:aws:iam::{account}:{kind}/{path}"
                if not prober.exists(arn):
                    return
                details, evidence = {}, "accepted as a principal in a resource policy"
                if path.startswith("aws-service-role/"):
                    details["aws_service"] = path.split("/")[1]
                    evidence = f"service-linked role: the account uses or used {details['aws_service']}"
                ctx.add(Finding("aws", f"iam-{kind}", arn, access=Access.EXISTS, attribution=Attribution.CONFIRMED,
                                evidence=evidence, details=details, tier=Tier.QUIET))

            ctx.map(check, items, resume_key=lambda item: f"{item[0]}/{item[1]}")
        finally:
            with ctx.control.shield():  # delete the probe queue even when skipping or stopping
                prober.close()


def cleanup(ctx: Context) -> None:
    """Deletes probe queues left by an interrupted run."""
    sqs = aws(ctx).client("sqs", REGION)
    urls = sqs.list_queues(QueueNamePrefix=PREFIX).get("QueueUrls", [])
    for url in urls:
        sqs.delete_queue(QueueUrl=url)
        ctx.log(f"deleted {url}")
    iam = aws(ctx).session.client("iam")
    try:
        roles = leftover_roles(iam)
    except ClientError:
        roles = []
        ctx.log("could not list roles: check for ces-probe- roles yourself")
    for role in roles:
        delete_role(iam, role)
        ctx.log(f"deleted role {role}")
    records = list(Path("runs").glob(f"{RECORD}*.json"))  # roles borrowed by s3-account and not put back
    for record in records:
        restore(iam, record, ctx.log)
    if not (urls or roles or records):
        ctx.log("nothing to clean up")
