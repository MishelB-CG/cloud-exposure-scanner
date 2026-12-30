"""Sign the OPERATOR in to Google. Only gcp.authenticated uses the session.

gcloud writes to a configuration folder of our own, so existing gcloud and Application Default
Credentials are left alone, and the new credentials are revoked when the run ends.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from ...core import login as cli
from .authenticated import operator_headers

METHODS = ("browser", "device")
LABELS = {
    "browser": ("Browser (gcloud)", "gcloud"),
    "device": ("Another device: open a link and paste the code (gcloud)", "gcloud"),
}


def has_session(args) -> bool:
    try:
        operator_headers(None)
        return True
    except Exception:  # google-auth raises many unrelated types
        return False


def login(args):
    folder = tempfile.mkdtemp(prefix="ces-gcloud-")
    env = {"CLOUDSDK_CONFIG": folder}

    def logout() -> None:
        try:
            if (Path(folder) / "application_default_credentials.json").exists():
                cli.run(["gcloud", "auth", "application-default", "revoke", "--quiet"], env)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    command = ["gcloud", "auth", "application-default", "login"]
    try:
        cli.run(command + (["--no-launch-browser"] if args.login == "device" else []), env)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    args.credentials = str(Path(folder) / "application_default_credentials.json")
    return logout
