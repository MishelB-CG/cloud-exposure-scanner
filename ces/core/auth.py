"""Decides, before a scan starts, whether it runs signed in or not."""
from __future__ import annotations

import shutil
import sys

from . import prompt

NAMES = {"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud"}


def say(message: str) -> None:
    print(message, file=sys.stderr)


def choose_method(provider) -> str | None:
    """Ask: stay unauthenticated (the default) or sign in, and how. None means unauthenticated."""
    methods = [m for m, (_, program) in provider.login_labels.items() if not program or shutil.which(program)]
    name = NAMES.get(provider.name, provider.name)
    options = ["Unauthenticated"] + (["Authenticated (sign in with your own account)"] if methods else [])
    say(f"No {name} credentials given and no active session found.")
    if not methods:
        say(f"No sign-in method is available: install {', '.join(sorted({p for _, p in provider.login_labels.values()}))}.")
    if prompt.select("Run the scan:", options) == 0:
        return None
    return methods[prompt.select("Sign-in method:", [provider.login_labels[m][0] for m in methods])]


def authenticate(provider, args, selected: list) -> tuple:
    """(logout or None, modules to run, names of the modules skipped for lack of credentials)."""
    if not provider.login:
        return None, selected, []
    uses = not provider.login_for or any(c.name in provider.login_for for c in selected)
    if args.login:
        if not uses:
            say("ces: --login ignored: no selected module uses your credentials")
            return None, selected, []
        return provider.login(args), selected, []
    if not uses or provider.credentials_given(args) or provider.has_session(args):
        return None, selected, []
    if not args.no_prompt and prompt.interactive():
        args.login = choose_method(provider)
        if args.login:
            return provider.login(args), selected, []
    args.anonymous = True
    skipped = [c.name for c in selected if c.name in provider.needs_login]
    say("Running unauthenticated" + (f"; skipping {', '.join(skipped)} (need credentials)" if skipped else "")
        + ". Use --login to sign in.")
    return None, [c for c in selected if c.name not in provider.needs_login], skipped
