"""Sign the OPERATOR in to AWS."""
from __future__ import annotations

from getpass import getpass

import boto3
from botocore.config import Config

from ...core import login as cli

METHODS = ("browser", "device", "sso", "sso-device", "keys")
PROFILE = "ces"  # keeps 'aws login' away from the operator's default profile
LABELS = {
    "browser": ("Browser: AWS console sign-in (aws login)", "aws"),
    "device": ("Another device: paste a code (aws login --remote)", "aws"),
    "sso": ("IAM Identity Center, in the browser (configured profile)", "aws"),
    "sso-device": ("IAM Identity Center, device code (configured profile)", "aws"),
    "keys": ("Paste access keys (kept in memory only)", ""),
}


def has_session(args) -> bool:
    try:
        config = Config(connect_timeout=5, read_timeout=5, retries={"max_attempts": 1})
        boto3.Session().client("sts", region_name="us-east-1", config=config).get_caller_identity()
        return True
    except Exception:  # no, expired or unreachable credentials all mean: nothing to pick up
        return False


def login(args):
    method = args.login
    if method in ("browser", "device"):  # AWS CLI 2.32+
        args.profile = args.profile or PROFILE
        cli.run(["aws", "login", "--profile", args.profile] + (["--remote"] if method == "device" else []))
    elif method in ("sso", "sso-device"):  # IAM Identity Center; the profile must already be configured
        cli.run(["aws", "sso", "login"] + (["--profile", args.profile] if args.profile else [])
                + (["--use-device-code"] if method == "sso-device" else []))
    else:  # held in memory for this run only
        keys = {"aws_access_key_id": input("AWS access key ID: ").strip(),
                "aws_secret_access_key": getpass("AWS secret access key: ").strip(),
                "aws_session_token": getpass("AWS session token (Enter if none): ").strip() or None}
        if not (keys["aws_access_key_id"] and keys["aws_secret_access_key"]):
            raise cli.LoginError("an access key ID and secret access key are required")
        args.aws_keys = keys
    return None
