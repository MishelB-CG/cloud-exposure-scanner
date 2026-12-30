"""AWS provider. The target is an account ID; the operator needs their own AWS credentials."""
from __future__ import annotations

import re

from ...core.module import Provider
from .catalog import PublicCatalog
from .iam import IamPrincipals, cleanup
from .signin import LABELS, METHODS, has_session, login
from .named import NamedResources
from .s3 import S3Buckets
from .shared import PublicShared
from .signed import SignedS3
from .web import WebNames
from .website import AwsWebsite


def add_arguments(parser) -> None:
    parser.add_argument("--account-id", "-a", help="target 12-digit AWS account ID")
    parser.add_argument("--people", help="file of full names; tried as IAM user names in several formats")
    parser.add_argument("--profile", help="YOUR AWS CLI profile, used to make the queries")
    parser.add_argument("--region", action="append", default=[], help="limit to these regions (default: all enabled)")


def targets(args) -> dict:
    account = (args.account_id or "").replace("-", "").strip()
    if not re.fullmatch(r"\d{12}", account):
        raise ValueError("--account-id must be a 12-digit AWS account ID")
    args.account_id = account
    return {"account_id": account, "domains": args.domain}


PROVIDER = Provider(
    name="aws",
    help="scan for an AWS account ID",
    add_arguments=add_arguments,
    targets=targets,
    modules=[PublicCatalog, PublicShared, IamPrincipals, AwsWebsite, S3Buckets, SignedS3, NamedResources, WebNames],
    cleanup=cleanup,
    login=login,
    login_methods=METHODS,
    login_labels=LABELS,
    needs_login=("aws.public-catalog", "aws.public-shared", "aws.iam", "aws.s3-signed"),
    credentials_given=lambda args: bool(args.profile),
    has_session=has_session,
)
