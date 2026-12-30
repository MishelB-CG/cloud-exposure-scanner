"""GCP provider. The target is a project ID or number, a domain, app files or a name.

No credentials are needed except for gcp.authenticated, which uses the operator's own.
There is deliberately no principal (email) enumeration module: the known technique adds real IAM
bindings and could leave one behind if interrupted.
"""
from __future__ import annotations

from pathlib import Path

from ...core.module import Provider
from .apikeys import ApiKeys
from .authenticated import Authenticated
from .common import project_id
from .firebase import Firebase
from .functions import Functions
from .signin import LABELS, METHODS, has_session, login
from .projects import Projects
from .registry import Registry
from .serviceaccounts import ServiceAccounts
from .storage import Buckets
from .web import WebApps
from .website import GcpWebsite


def add_arguments(parser) -> None:
    parser.add_argument("--project", "-p", action="append", default=[], help="target project ID (repeatable)")
    parser.add_argument("--project-number", action="append", default=[], help="target project number (repeatable)")
    parser.add_argument("--org-id", help="target organization ID (label only: its projects cannot be listed)")
    parser.add_argument("--seed-file", action="append", default=[],
                        help="app config, JavaScript or decompiled app text to harvest identifiers from (repeatable)")
    parser.add_argument("--region", action="append", default=[], help="regions to try (default: a common subset)")
    parser.add_argument("--credentials", help="YOUR credentials file for authenticated checks (default: ADC)")
    parser.add_argument("--quota-project", help="YOUR project to bill authenticated API calls to")


def targets(args) -> dict:
    args.project = list(dict.fromkeys(p.strip().lower() for p in args.project))
    invalid = [p for p in args.project if not project_id(p)]
    if invalid:
        raise ValueError(f"not a GCP project ID: {', '.join(invalid)}")
    args.project_number = list(dict.fromkeys(n.strip() for n in args.project_number))
    if not all(n.isdigit() for n in args.project_number):
        raise ValueError("--project-number must be digits")
    args.domain = [d.strip().lower().rstrip(".") for d in args.domain]
    for path in args.seed_file:
        if not Path(path).is_file():
            raise ValueError(f"seed file not found: {path}")
    if not (args.project or args.project_number or args.domain or args.keyword or args.seed_file):
        raise ValueError("give --project, --project-number, --domain, --seed-file or --keyword "
                         "(an organization ID alone reveals nothing)")
    return {"projects": args.project, "project_numbers": args.project_number, "org_id": args.org_id,
            "domains": args.domain}


PROVIDER = Provider(
    name="gcp",
    help="scan for GCP projects, domains or names",
    add_arguments=add_arguments,
    targets=targets,
    modules=[GcpWebsite, Projects, ServiceAccounts, ApiKeys, Buckets, Firebase, WebApps, Functions, Registry, Authenticated],
    seeds=lambda args: list(args.project),
    login=login,
    login_methods=METHODS,
    login_for=("gcp.authenticated",),
    needs_login=("gcp.authenticated",),
    login_labels=LABELS,
    credentials_given=lambda args: bool(args.credentials),
    has_session=has_session,
)
