"""`ces multicloud` (`mc`): the AWS, Azure and GCP scans in one run, with one combined report.

Nothing is signed in unless chosen: ambient sessions are picked up only for the providers ticked at
the start (or named with --profile / --credentials). Without a terminal it is all unauthenticated.
"""
from __future__ import annotations

import copy
import os
import shutil
import sys

import boto3
from botocore.config import Config

from .core import auth, prompt
from .core.login import LoginError

ORDER = ("aws", "azure", "gcp")
SIGN_IN, STAY_OUT = "Sign in (new session)", "Stay unauthenticated for AWS"
FROM_ENVIRONMENT = "Credentials in environment variables"


def add_arguments(parser) -> None:
    parser.add_argument("--unauthenticated", action="store_true", help="use no credentials for any provider")
    parser.add_argument("--people", help="file of full names (AWS and Azure user names)")
    g = parser.add_argument_group("AWS")
    g.add_argument("--account-id", "-a", help="target 12-digit account ID")
    g.add_argument("--profile", help="YOUR AWS CLI profile")
    g.add_argument("--aws-region", action="append", default=[], help="limit AWS to these regions")
    g = parser.add_argument_group("Azure")
    g.add_argument("--tenant-id", "-t", help="target Entra tenant ID")
    g.add_argument("--subscription-id", action="append", default=[], help="target subscription ID (repeatable)")
    g.add_argument("--login-tenant", help="YOUR tenant to sign in to")
    g.add_argument("--usernames", help="file of user names for azure.users")
    g = parser.add_argument_group("GCP")
    g.add_argument("--project", "-p", action="append", default=[], help="target project ID (repeatable)")
    g.add_argument("--project-number", action="append", default=[], help="target project number (repeatable)")
    g.add_argument("--org-id", help="target organization ID (label only)")
    g.add_argument("--seed-file", action="append", default=[], help="files to harvest identifiers from (repeatable)")
    g.add_argument("--gcp-region", action="append", default=[], help="GCP regions to try")
    g.add_argument("--credentials", help="YOUR Google credentials file")
    g.add_argument("--quota-project", help="YOUR project to bill authenticated calls to")


def why_not(name: str, args) -> str:
    """Why a provider cannot run with what was given, or ''."""
    if name == "aws" and not args.account_id:
        return "needs --account-id"
    if name == "azure" and not (args.tenant_id or args.domain or args.keyword):
        return "needs --tenant-id, --domain or --keyword"
    if name == "gcp" and not (args.project or args.project_number or args.domain or args.keyword or args.seed_file):
        return "needs --project, --project-number, --domain, --keyword or --seed-file"
    return ""


def for_provider(name: str, args):
    """A copy of the arguments, shaped as that provider's own command would have them."""
    mine = copy.copy(args)
    mine.domain, mine.keyword = list(args.domain), list(args.keyword)
    mine.region = list(args.aws_region if name == "aws" else args.gcp_region if name == "gcp" else [])
    mine.login, mine.anonymous = None, False
    return mine


def operator_account(profile: str | None) -> str:
    """The account a profile signs in as, or '' if it does not work."""
    try:
        config = Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 1})
        session = boto3.Session(profile_name=profile)
        return session.client("sts", region_name="us-east-1", config=config).get_caller_identity()["Account"]
    except Exception:  # missing, expired or unreachable: all mean it cannot be used
        return ""


def methods(provider) -> list[str]:
    return [m for m, (_, program) in provider.login_labels.items() if not program or shutil.which(program)]


def sign_in(provider, args) -> tuple[bool, object]:
    """(signed in, logout). Asks for a method; the last choice is to give up."""
    offered = methods(provider)
    choice = prompt.select("Sign-in method:", [provider.login_labels[m][0] for m in offered] + ["Cancel"])
    if choice == len(offered):
        return False, None
    args.login = offered[choice]
    try:
        return True, provider.login(args)
    except (LoginError, OSError) as exc:
        auth.say(f"Sign-in failed: {exc}")
        args.login = None
        return False, None


def aws_credentials(provider, args) -> tuple[bool, object]:
    """Lists the profiles and lets the operator pick one that works."""
    profiles = boto3.Session().available_profiles
    options = list(profiles) + ([FROM_ENVIRONMENT] if os.environ.get("AWS_ACCESS_KEY_ID") else [])
    options += ([SIGN_IN] if methods(provider) else []) + [STAY_OUT]
    last = None
    while True:
        start = options.index("default") if "default" in options else 0
        choice = options[prompt.select("AWS: which credentials?", options, default=start)]
        if choice == STAY_OUT:
            return False, None
        if choice == SIGN_IN:
            args.profile = last  # used by the Identity Center methods; browser sign-in picks its own
            offered_login = copy.copy(args)
            done, logout = sign_in(provider, offered_login)
            if done:
                args.profile, args.login = offered_login.profile, offered_login.login
                args.aws_keys = getattr(offered_login, "aws_keys", None)
                return True, logout
            continue
        last = None if choice == FROM_ENVIRONMENT else choice
        account = operator_account(last)
        if account:
            args.profile = last
            auth.say(f"AWS: signed in to account {account}")
            return True, None
        auth.say(f"AWS: {choice} does not work (expired or invalid). Pick another, or sign in.")


def session_or_sign_in(provider, args) -> tuple[bool, object]:
    """Azure and GCP: the session already there, else a new one."""
    title = auth.NAMES[provider.name]
    if provider.has_session(args):
        auth.say(f"{title}: using the existing session")
        return True, None
    if not methods(provider):
        auth.say(f"{title}: no session, and no sign-in method is installed")
        return False, None
    auth.say(f"{title}: no active session found")
    return sign_in(provider, args)


def authenticate(providers: dict, runs: dict) -> list:
    """Decides for every provider before anything is scanned. Returns the logouts to run afterwards."""
    args = next(iter(runs.values()))
    given = {name for name, mine in runs.items() if providers[name].credentials_given(mine)}
    if args.unauthenticated and given:
        raise ValueError("--unauthenticated cannot be combined with --profile or --credentials")
    ticked: set = set()
    names = list(runs)
    if not args.unauthenticated and not args.no_prompt and prompt.interactive():
        boxes = prompt.multiselect("Authenticate to which providers? (none ticked = unauthenticated)",
                                   [auth.NAMES[n] for n in names],
                                   {i for i, n in enumerate(names) if n in given})
        ticked = {names[i] for i in boxes}
    else:
        ticked = given
    logouts = []
    for name, mine in runs.items():
        signed = name in ticked
        if signed and name not in given:
            obtain = aws_credentials if name == "aws" else session_or_sign_in
            signed, logout = obtain(providers[name], mine)
            if logout:
                logouts.append(logout)
        mine.anonymous = not signed
        if not signed:
            mine.profile = mine.credentials = None
            auth.say(f"{auth.NAMES[name]}: unauthenticated")
    return logouts
