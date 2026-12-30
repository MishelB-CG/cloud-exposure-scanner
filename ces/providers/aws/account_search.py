"""Which AWS account owns a bucket you can read (the s3-account-search technique, WeAreCloudar).

A role in the OPERATOR's account is assumed with a session policy that allows S3 only when
s3:ResourceAccount matches a prefix. Whether the request still works tells us the next digit.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from urllib.parse import unquote, urlsplit

from botocore.exceptions import ClientError

PREFIX = "ces-probe-"
ROLE_HELP = """To use a role of your own, pass --role-arn. It needs:
  - a permissions policy allowing s3:GetObject and s3:ListBucket on the target (Resource "*" is simplest)
  - a trust policy letting your identity assume it, and your identity allowed sts:AssumeRole on it
Each session is narrowed with a session policy. The role itself is changed only if it cannot be
assumed or cannot read the path, and only if you agree (--update-role)."""


class CannotAssume(ValueError):
    pass


class CannotRead(ValueError):
    pass


def read_policy(bucket: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]})
DENIED = ("403", "AccessDenied", "Forbidden")
ADDED = "ces-account-search"  # inline policy and trust statement added to a borrowed role
RECORD = "borrowed-role-"      # file under runs/ saying what to undo, removed once undone
# seconds to wait for a change to a role to take effect. After a refused AssumeRole, a changed trust
# policy took about 300s to be honoured when measured; permission changes are much quicker
TRUST_WAIT, POLICY_WAIT = 420, 90


def parse(path: str) -> tuple[str, str]:
    """(bucket, key) from s3://, arn:aws:s3:::, an S3 URL, or bucket/key."""
    path = path.strip()
    if path.startswith(("http://", "https://")):
        url = urlsplit(path)
        host, rest = (url.hostname or ""), unquote(url.path.lstrip("/"))
        if not host.endswith(".amazonaws.com"):
            raise ValueError("not an S3 URL (give s3://bucket/key or an amazonaws.com URL)")
        labels = host.split(".")
        start = next((i for i, label in enumerate(labels) if label == "s3" or label.startswith("s3-")), None)
        if start is None:
            raise ValueError("not an S3 URL")
        bucket = ".".join(labels[:start])
        if not bucket:
            bucket, _, rest = rest.partition("/")
    else:
        for scheme in ("s3://", "arn:aws:s3:::"):
            path = path.removeprefix(scheme)
        bucket, _, rest = path.partition("/")
    if not (3 <= len(bucket) <= 63):
        raise ValueError(f"no bucket name in '{path}'")
    return bucket, rest


def policy(prefix: str = "") -> str:
    statement = {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
    if prefix:
        statement["Condition"] = {"StringLike": {"s3:ResourceAccount": [f"{prefix}*"]}}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def search(works, progress=lambda digits: None) -> str:
    """works(prefix) says whether the request succeeds when limited to accounts starting with prefix."""
    if not works(""):
        raise CannotRead("the role cannot read this path: it needs s3:GetObject (for an object) or s3:ListBucket "
                         "(for a bucket), and the bucket must be public or shared with your account")
    found = ""
    while len(found) < 12:
        for digit in "0123456789":
            if works(found + digit):
                found += digit
                progress(found)
                break
        else:
            raise RuntimeError(f"no digit matched after '{found}': access may have changed, try again")
    return found


class TemporaryRole:
    """A role in the operator's account that may only read S3, deleted afterwards."""

    def __init__(self, session, bucket: str):
        self.bucket = bucket
        self.iam = session.client("iam")
        account = session.client("sts").get_caller_identity()["Account"]
        self.name = PREFIX + uuid.uuid4().hex[:12]
        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"}]}
        self.arn = self.iam.create_role(RoleName=self.name, AssumeRolePolicyDocument=json.dumps(trust),
                                        Tags=[{"Key": "created-by", "Value": "cloud-exposure-scanner"}])["Role"]["Arn"]

    def __enter__(self) -> "TemporaryRole":
        try:
            self.iam.put_role_policy(RoleName=self.name, PolicyName="read-s3", PolicyDocument=read_policy(self.bucket))
        except BaseException:
            delete_role(self.iam, self.name)
            raise
        return self

    def __exit__(self, *_) -> None:
        delete_role(self.iam, self.name)


def delete_role(iam, name: str) -> None:
    for attempt in range(3):
        try:
            for policy_name in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=policy_name)
            iam.delete_role(RoleName=name)
            return
        except ClientError:
            if attempt == 2:
                raise
            time.sleep(3)


class BorrowedRole:
    """An existing role of the operator's, given read access to one bucket for the length of the search.

    An inline policy is added. If the role could not be assumed, a statement letting the caller
    assume it is added to its trust policy. Both are put back on exit; the original trust policy is
    also saved to a file first, in case the process is killed.
    """

    def __init__(self, session, role_arn: str, bucket: str, add_trust: bool, backup_dir: str = "runs",
                 log=lambda message: None):
        self.iam = session.client("iam")
        identity = session.client("sts").get_caller_identity()
        account = identity["Account"]
        if role_arn.split(":")[4:5] != [account]:
            raise ValueError(f"{role_arn} is not in your account ({account}), so it cannot be changed")
        self.name, self.bucket, self.add_trust, self.log = role_arn.split("/")[-1], bucket, add_trust, log
        # an assumed-role caller cannot be named reliably in a trust policy, so trust the account
        self.principal = identity["Arn"] if ":user/" in identity["Arn"] else f"arn:aws:iam::{account}:root"
        self.record = Path(backup_dir) / f"{RECORD}{self.name}.json"

    def __enter__(self) -> "BorrowedRole":
        if ADDED in self.iam.list_role_policies(RoleName=self.name)["PolicyNames"]:
            raise ValueError(f"role {self.name} already has a '{ADDED}' policy from an earlier run; "
                             "run 'ces cleanup aws' first")
        original = self.iam.get_role(RoleName=self.name)["Role"]["AssumeRolePolicyDocument"] if self.add_trust else None
        self.record.parent.mkdir(parents=True, exist_ok=True)
        self.record.write_text(json.dumps({"role": self.name, "trust": original}, indent=2), encoding="utf-8")
        try:
            if original:
                statements = original["Statement"]
                statements = statements if isinstance(statements, list) else [statements]
                changed = {**original, "Statement": statements + [{
                    "Sid": "cesAccountSearch", "Effect": "Allow", "Principal": {"AWS": self.principal},
                    "Action": "sts:AssumeRole"}]}
                self.iam.update_assume_role_policy(RoleName=self.name, PolicyDocument=json.dumps(changed))
                self.log(f"added to the trust policy of {self.name}: {self.principal} may assume it")
            self.iam.put_role_policy(RoleName=self.name, PolicyName=ADDED, PolicyDocument=read_policy(self.bucket))
            self.log(f"added the inline policy {ADDED} to {self.name}: read access to {self.bucket}")
        except BaseException:
            restore(self.iam, self.record, self.log)
            raise
        return self

    def __exit__(self, *_) -> None:
        restore(self.iam, self.record, self.log)


def restore(iam, record: Path, log=lambda message: None) -> None:
    """Undoes what a record file says was done to a role, then removes the file."""
    saved = json.loads(record.read_text(encoding="utf-8"))
    name, problems = saved["role"], []
    try:
        iam.delete_role_policy(RoleName=name, PolicyName=ADDED)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            problems.append(f"remove the inline policy {ADDED} ({exc})")
    if saved["trust"]:
        try:
            iam.update_assume_role_policy(RoleName=name, PolicyDocument=json.dumps(saved["trust"]))
        except ClientError as exc:
            problems.append(f"restore the trust policy saved in {record} ({exc})")
    if problems:
        raise RuntimeError(f"could not undo the changes to role {name}: " + "; ".join(problems))
    record.unlink()
    log(f"role {name} is back as it was")


def leftover_roles(iam) -> list[str]:
    return [r["RoleName"] for page in iam.get_paginator("list_roles").paginate() for r in page["Roles"]
            if r["RoleName"].startswith(PREFIX)]


def find_account(session, role_arn: str, bucket: str, key: str, region: str, progress=lambda d: None,
                 sleep=time.sleep, just_changed: bool = False, clock=time.monotonic, patience: int = POLICY_WAIT) -> str:
    sts = session.client("sts")
    ready = False
    patient = role_arn.split("/")[-1].startswith(PREFIX)  # a new role; changed ones are waited for below

    def works(prefix: str) -> bool:
        nonlocal ready
        for attempt in range(12):
            try:
                creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="ces-account-search",
                                        Policy=policy(prefix), DurationSeconds=900)["Credentials"]
                break
            except ClientError as exc:
                if ready or attempt == (11 if patient else 1):  # a new role takes a few seconds to become assumable
                    raise CannotAssume(f"cannot assume {role_arn}: {exc}\n{ROLE_HELP}") from exc
                sleep(3)
        ready = True
        s3 = session.client("s3", region_name=region, aws_access_key_id=creds["AccessKeyId"],
                            aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])
        try:
            if key:
                s3.head_object(Bucket=bucket, Key=key)
            else:
                s3.head_bucket(Bucket=bucket)
            return True
        except ClientError as exc:
            if str(exc.response.get("Error", {}).get("Code")) in DENIED:
                return False
            raise

    if not role_arn:
        raise ValueError("no role")
    if just_changed:  # IAM changes take a while to be seen everywhere
        deadline = clock() + patience
        while True:
            try:
                if works(""):
                    break
                problem = None
            except CannotAssume as exc:
                problem = exc
            if clock() > deadline:
                if problem:
                    raise problem
                break  # search() reports that the role cannot read the path
            sleep(5)
        sleep(8)
    return search(works, progress)
