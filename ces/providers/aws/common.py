"""Operator session shared by the AWS modules."""
from __future__ import annotations

import threading

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from ...core.context import Context, ModuleAbort


class Aws:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.session = boto3.Session(profile_name=ctx.args.profile, **(getattr(ctx.args, "aws_keys", None) or {}))
        self.config = Config(retries={"mode": "adaptive", "max_attempts": 8}, max_pool_connections=50,
                             connect_timeout=10, read_timeout=60)
        self._clients: dict = {}
        self._lock = threading.Lock()
        self._regions: list[str] = []
        self.operator = self.client("sts", "us-east-1").get_caller_identity()["Account"]

    def client(self, service: str, region: str):
        with self._lock:  # creating clients is not thread-safe; using them is
            key = (service, region)
            if key not in self._clients:
                created = self.session.client(service, region_name=region, config=self.config)
                created.meta.events.register("before-send", self.throttle(service, region))
                self._clients[key] = created
            return self._clients[key]

    def throttle(self, service: str, region: str):
        """Hook run before each HTTP request of a client, including further pages and retries."""
        def wait(event_name: str = "", **_) -> None:
            kind = "ec2-snapshots" if event_name.endswith(".DescribeSnapshots") else service
            self.ctx.throttle(f"aws:{kind}:{region}")
        return wait  # returning None lets botocore send the request

    def regions(self) -> list[str]:
        if not self._regions:
            chosen = self.ctx.args.region
            if chosen:
                self._regions = chosen
            else:
                found = self.client("ec2", "us-east-1").describe_regions()["Regions"]
                self._regions = sorted(r["RegionName"] for r in found)
        return self._regions


def aws(ctx: Context) -> Aws:
    if "aws" not in ctx.state:
        try:
            ctx.state["aws"] = Aws(ctx)
        except (BotoCoreError, ClientError) as exc:
            raise ModuleAbort(f"no usable AWS credentials ({exc}); pass --profile or --login") from exc
        if ctx.state["aws"].operator == ctx.args.account_id:
            ctx.warn("the operator account IS the target: this is not an outside view")
    return ctx.state["aws"]


# enabled in every account; used when there is no operator session to ask
DEFAULT_REGIONS = ("ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-southeast-1 ap-southeast-2 "
                   "ca-central-1 eu-central-1 eu-north-1 eu-west-1 eu-west-2 eu-west-3 sa-east-1 us-east-1 "
                   "us-east-2 us-west-1 us-west-2").split()


# off by default in an account; names can still exist there if the owner turned them on
OPT_IN_REGIONS = ("af-south-1 ap-east-1 ap-east-2 ap-south-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 "
                  "ap-southeast-6 ap-southeast-7 ca-west-1 eu-central-2 eu-south-1 eu-south-2 il-central-1 "
                  "me-central-1 me-south-1 mx-central-1").split()


def public_regions(ctx: Context, from_level: int) -> list[str]:
    """Regions for checks that need no region enabled in your account."""
    if ctx.args.region or ctx.level < from_level:
        return regions(ctx)
    return list(dict.fromkeys([*regions(ctx), *DEFAULT_REGIONS, *OPT_IN_REGIONS]))


def anonymous(ctx: Context) -> bool:
    return getattr(ctx.args, "anonymous", False)


def regions(ctx: Context) -> list[str]:
    if anonymous(ctx):
        return ctx.args.region or DEFAULT_REGIONS
    return aws(ctx).regions()


def region_note(ctx: Context, session: Aws) -> None:
    if not ctx.args.region:
        ctx.note(f"covered the {len(session.regions())} regions enabled in your account; opt-in regions not enabled there were skipped")


def error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")
