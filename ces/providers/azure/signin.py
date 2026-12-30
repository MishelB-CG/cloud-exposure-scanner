"""Sign the OPERATOR in to Azure. Only azure.gallery uses the session."""
from __future__ import annotations

from ...core import login as cli
from .common import ARM
from .gallery import operator_token

METHODS = ("browser", "device", "cli")
LABELS = {
    "browser": ("Browser", ""),
    "device": ("Device code: sign in on any device", ""),
    "cli": ("Azure CLI (az login)", "az"),
}


def has_session(args) -> bool:
    return bool(operator_token())


def login(args):
    if args.login == "cli":
        cli.run(["az", "login"] + (["--tenant", args.login_tenant] if args.login_tenant else []))
        return None
    from azure.identity import DeviceCodeCredential, InteractiveBrowserCredential

    kind = InteractiveBrowserCredential if args.login == "browser" else DeviceCodeCredential
    # --login-tenant is the operator's own tenant; --tenant-id is the target's and is never signed in to
    credential = kind(**({"tenant_id": args.login_tenant} if args.login_tenant else {}))
    try:
        args.azure_token = credential.get_token(f"{ARM}/.default").token  # in memory only
    except Exception as exc:  # azure-identity raises several unrelated types
        raise cli.LoginError(f"Azure login failed: {exc}") from exc
    return None
