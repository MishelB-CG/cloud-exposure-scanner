"""Command line: ces <aws|azure|gcp|multicloud> ... | ces modules | ces wordlists update | ces cleanup <provider>"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError

from . import multicloud, report, seeds
from .core import auth, keyboard, menu, modes, prompt, runner, scope
from .core.context import Context
from .core.control import StopScan
from .core.store import Store
from .wordlists import WordlistError, Wordlists

PROVIDER_NAMES = ("aws", "azure", "gcp")


def load_providers() -> dict:
    return {name: importlib.import_module(f"ces.providers.{name}").PROVIDER for name in PROVIDER_NAMES}


def build_parser(providers: dict) -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    g = common.add_argument_group("common options")
    g.add_argument("-m", "--mode", action="append", help=f"repeatable or comma-separated. {modes.help_text()}")
    g.add_argument("-k", "--keyword", action="append", default=[], help="organization or project name to seed guesses (repeatable)")
    g.add_argument("-d", "--domain", action="append", default=[], help="domain owned by the target (repeatable)")
    g.add_argument("--no-subdomains", dest="subdomains", action="store_false",
                   help="with --domain, read only the domain and www instead of discovering subdomains")
    g.add_argument("--approve", action="append", default=[], metavar="PATTERN",
                   help="also check referenced resources matching this, though not clearly the target's (repeatable)")
    g.add_argument("-w", "--wordlist", action="append", default=[], help="extra wordlist file (repeatable)")
    g.add_argument("-l", "--level", choices=seeds.LEVELS, default="normal",
                   help="how many names to try: quick, normal (default), deep or max")
    g.add_argument("--limit", type=int, default=0, help="use only the first N lines of each built-in list (quick run)")
    g.add_argument("--only", action="append", default=[], help="run only these modules (repeatable)")
    g.add_argument("--skip", action="append", default=[], help="skip these modules (repeatable)")
    g.add_argument("--scope", help="YAML file of authorized targets; refuse anything not listed")
    g.add_argument("-o", "--output", default="runs", help="output directory (default: runs)")
    g.add_argument("--resume", action="store_true", help="keep previous results and skip candidates already checked")
    g.add_argument("--rate", type=float, default=20.0, help="requests per second per service (default: 20); documented vendor limits are never exceeded")
    g.add_argument("--dns-rate", type=float, default=200.0,
                   help="DNS lookups per second (default: 200); lowered automatically if lookups time out")
    g.add_argument("--workers", type=int, default=16, help="concurrent requests (default: 16)")
    g.add_argument("--no-prompt", action="store_true",
                   help="never ask; without a session, run unauthenticated")
    g.add_argument("--dry-run", action="store_true", help="show which modules would run, then exit")
    g.add_argument("-v", "--verbose", action="store_true", help="also print module steps, coverage notes and error details")

    parser = argparse.ArgumentParser(prog="ces", description="Find externally exposed cloud resources.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, provider in providers.items():
        p = sub.add_parser(name, parents=[common], help=provider.help, description=provider.help)
        provider.add_arguments(p)
        _add_login(p, provider)

    m = sub.add_parser("multicloud", aliases=["mc"], parents=[common],
                       help="scan AWS, Azure and GCP in one run", description="Scan AWS, Azure and GCP in one run.")
    multicloud.add_arguments(m)

    sub.add_parser("modules", help="list modules and the modes that run them")
    a = sub.add_parser("s3-account", help="find the AWS account that owns a bucket or object you can read")
    a.add_argument("path", help="s3://bucket/key, an S3 URL, or bucket/key")
    a.add_argument("--profile", help="YOUR AWS CLI profile")
    a.add_argument("--role-arn", help="existing role in your account that can read S3; default: create a temporary one and delete it")
    a.add_argument("--update-role", action="store_true",
                   help="if --role-arn cannot be assumed or cannot read the path, change it temporarily without asking")
    a.add_argument("--no-prompt", action="store_true", help="never ask; do not change roles or offer to scan")
    if "aws" in providers:
        _add_login(a, providers["aws"])
    w = sub.add_parser("wordlists", help="download the third-party wordlists")
    w.add_argument("action", choices=["update"])
    c = sub.add_parser("cleanup", help="remove leftover probe resources from your own cloud account")
    csub = c.add_subparsers(dest="provider", required=True)
    for name, provider in providers.items():
        if provider.cleanup:
            q = csub.add_parser(name)
            provider.add_arguments(q)
            _add_login(q, provider)
    return parser


def _add_login(parser, provider) -> None:
    if provider.login:
        parser.add_argument("--login", choices=provider.login_methods,
                            help="sign in with YOUR account first and use that session for authenticated checks")


def _slug(targets: dict) -> str:
    first = next((v for v in targets.values() if v), "target")
    first = first[0] if isinstance(first, list) else first
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(first))[:60]


CHECKPOINT = "checkpoint.json"


def resume_command(argv: list[str]) -> str:
    words = ["ces", *[a for a in argv if a != "--resume"], "--resume"]
    return subprocess.list2cmdline(words) if os.name == "nt" else shlex.join(words)


def scan(provider, args) -> int:
    tiers = modes.resolve(args.mode)
    targets = provider.targets(args)
    if args.scope:
        scope.check(args.scope, targets)
    selected = runner.select(provider, tiers, args.only, args.skip)
    if not selected:
        print(f"No {provider.name} module runs in mode '{','.join(args.mode or ['all'])}'.", file=sys.stderr)
        return 1
    if args.dry_run:
        for cls in selected:
            used = ", ".join(t.name.lower() for t in sorted(cls.tiers & tiers))
            print(f"{cls.name:22} [{used}] {cls.description}")
        return 0

    args.login = getattr(args, "login", None)
    logout, selected, skipped = auth.authenticate(provider, args, selected)
    if not selected:
        print("Nothing left to run without credentials.", file=sys.stderr)
        return 1
    try:
        return _run(provider, args, tiers, targets, selected, skipped)
    finally:
        if logout:
            logout()


def scan_all(providers: dict, args) -> int:
    """multicloud: every provider that has a target, one after the other, then one report."""
    tiers = modes.resolve(args.mode)
    args.domain = [d.strip().lower().rstrip(".") for d in args.domain]
    known = {c.name for p in providers.values() for c in p.modules}
    known |= {name.split(".", 1)[1] for name in known}
    unknown = [n for n in args.only + args.skip if n not in known]
    if unknown:
        raise ValueError(f"unknown module(s): {', '.join(unknown)} (see 'ces modules')")

    runs, targets, selected = {}, {}, {}
    for name in multicloud.ORDER:
        provider = providers[name]
        problem = multicloud.why_not(name, args)
        if problem:
            auth.say(f"{auth.NAMES[name]} is not scanned: {problem}")
            continue
        mine = multicloud.for_provider(name, args)
        targets[name] = provider.targets(mine)
        if args.scope:
            scope.check(args.scope, targets[name])
        here = {c.name for c in provider.modules} | {c.name.split(".", 1)[1] for c in provider.modules}
        only = [n for n in args.only if n in here]
        if args.only and not only:
            continue
        chosen = runner.select(provider, tiers, only, [n for n in args.skip if n in here])
        if chosen:
            runs[name], selected[name] = mine, chosen
    if not runs:
        raise ValueError("nothing to scan: give --account-id, --tenant-id, --domain, --project or --keyword")
    if args.dry_run:
        for name in runs:
            for cls in selected[name]:
                print(f"{cls.name:22} {cls.description}")
        return 0

    logouts = multicloud.authenticate(providers, runs)
    harvested: dict = {}  # the website is read once and shared
    findings, notes, errors, status = [], [], [], 0
    try:
        for name, mine in runs.items():
            provider = providers[name]
            skipped = [c.name for c in selected[name] if mine.anonymous and c.name in provider.needs_login]
            chosen = [c for c in selected[name] if c.name not in skipped]
            if not chosen:
                continue
            print(f"\n=== {auth.NAMES[name]} ===", file=sys.stderr)
            outcome: dict = {}
            status = max(status, _run(provider, mine, tiers, targets[name], chosen, skipped, harvested, outcome))
            findings += outcome.get("findings", [])
            notes += [f"{name}: {n}" for n in outcome.get("notes", [])]
            errors += outcome.get("errors", [])
            if outcome.get("stopped"):
                notes.append("stopped at your request: later providers were not scanned")
                break
    finally:
        for logout in logouts:
            logout()

    everything = {"domains": args.domain, "account": args.account_id, "keywords": args.keyword}
    directory = Path(args.output) / f"multicloud-{_slug(everything)}"
    paths = report.write(directory, findings, {
        "provider": "multicloud", "scanned": ", ".join(runs), "authenticated":
        ", ".join(n for n, a in runs.items() if not a.anonymous) or "none",
        "mode": ",".join(args.mode or ["all"]), "level": args.level, "notes": notes, "errors": errors})
    shown = report.reportable(findings)
    print(f"\nAll providers: {len(shown)} finding(s), {sum(f.access == 'public' for f in shown)} public",
          file=sys.stderr)
    print(f"Combined report: {paths['html']}")
    return status


def _run(provider, args, tiers, targets, selected, skipped=(), shared: dict | None = None,
         outcome: dict | None = None) -> int:
    directory = Path(args.output) / f"{provider.name}-{_slug(targets)}"
    directory.mkdir(parents=True, exist_ok=True)
    store = Store(str(directory / "state.db"), resume=args.resume)
    keywords = seeds.keywords(args.keyword, args.domain) + list(provider.seeds(args))
    ctx = Context(args, tiers, store, Wordlists(extra=args.wordlist, limit=args.limit, level=seeds.LEVELS.index(args.level)),
                  list(dict.fromkeys(keywords)), rate=args.rate, workers=args.workers, verbose=args.verbose)
    ctx.state.update(shared or {})
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    status = 0
    checkpoint = directory / CHECKPOINT
    if args.resume and checkpoint.exists() and not args.only:
        left_out = set(json.loads(checkpoint.read_text(encoding="utf-8"))["excluded"])
        if left_out:
            selected = [c for c in selected if c.name not in left_out]
            ctx.warn(f"resuming a checkpoint; not running the modules you left out: {', '.join(sorted(left_out))}")
    stopped = None
    try:
        dropped = ctx.dns.drop_silent_servers()
        if dropped:
            ctx.warn(f"DNS server(s) {', '.join(map(str, dropped))} do not answer; using the others")
        for name in skipped:
            ctx.note(f"{name}: not run, no credentials")
        listening = prompt.interactive()
        if listening:
            print("Press s for status and options, Ctrl+C to stop.", file=sys.stderr)
        begun = time.monotonic()
        with keyboard.Listener(lambda: menu.show(ctx, begun)) if listening else nullcontext() as listener:
            ctx.listener = listener
            runner.run(ctx, selected)
    except KeyboardInterrupt:
        status = 130
    except StopScan as exc:
        stopped = exc
        status = 0 if exc.checkpoint else 130
        ctx.note("stopped at your request: not everything was checked")
    if stopped and stopped.checkpoint:
        excluded = sorted(ctx.control.disabled | ctx.control.skipped)
        checkpoint.write_text(json.dumps({"excluded": excluded}), encoding="utf-8")
    else:
        checkpoint.unlink(missing_ok=True)
    errors = [f"{module}: {message} (x{n})" for (module, message), n in ctx.errors.most_common(30)]
    meta = {"provider": provider.name, **{k: v for k, v in targets.items() if v},
            "seeds": ", ".join(ctx.seeds) or "none", "mode": ",".join(args.mode or ["all"]), "level": args.level,
            "modules": ", ".join(c.name for c in selected), "started": started,
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "notes": ctx.notes, "errors": errors}
    findings = store.findings()
    paths = report.write(directory, findings, meta)
    store.close()
    if shared is not None:
        shared.update({k: ctx.state[k] for k in ("webrefs", "dangling") if k in ctx.state})
    if outcome is not None:
        outcome.update(findings=findings, notes=ctx.notes, errors=errors, stopped=bool(stopped) or status == 130)
    if errors:
        modules = ", ".join(sorted({module for module, _ in ctx.errors}))
        ctx.warn(f"{sum(ctx.errors.values())} check(s) got no usable answer and are unknown ({modules}). "
                 "Details are in the report; --resume retries them.")
        for line in errors[:5]:
            ctx.debug(line)
    shown = report.reportable(findings)
    public = sum(f.access == "public" for f in shown)
    print(ctx.console.paint(f"\n{len(shown)} finding(s), {public} public", "bold")
          + (f". {len(ctx.notes)} coverage note(s) in the report" if ctx.notes else ""), file=sys.stderr)
    print(f"Report: {paths['html']}")
    if stopped and stopped.checkpoint:
        print(f"Checkpoint saved. Continue with:\n  {resume_command(args.argv)}")
    return status


def s3_account(provider, args) -> int:
    import boto3

    from .providers.aws import account_search as search

    args.login = getattr(args, "login", None)
    if args.login:
        provider.login(args)
    bucket, key = search.parse(args.path)
    session = boto3.Session(profile_name=args.profile, **(getattr(args, "aws_keys", None) or {}))
    answer = Context(args, modes.resolve(None), Store(), Wordlists(), []).http.head(f"https://s3.amazonaws.com/{bucket}")
    if answer is None or answer.status_code == 404:
        raise ValueError(f"bucket '{bucket}' does not exist or S3 is unreachable")
    region = answer.headers.get("x-amz-bucket-region", "us-east-1")
    print(f"Searching for the owner of {bucket} ({region}), up to 120 requests...", file=sys.stderr)
    progress = lambda digits: print(f"  {digits:.<12}", file=sys.stderr)
    say = lambda message: print(message, file=sys.stderr)
    try:
        if args.role_arn:
            try:
                account = search.find_account(session, args.role_arn, bucket, key, region, progress)
            except (search.CannotAssume, search.CannotRead) as exc:
                if not may_change_role(args, exc, bucket):
                    raise
                assume = isinstance(exc, search.CannotAssume)
                stop_cleanly_when_terminated()
                with search.BorrowedRole(session, args.role_arn, bucket, assume, log=say):
                    patience = search.TRUST_WAIT if assume else search.POLICY_WAIT
                    say("Waiting for IAM to apply the change"
                        + (": a new trust statement usually takes about 5 minutes..." if assume else "..."))
                    account = search.find_account(session, args.role_arn, bucket, key, region, progress,
                                                  just_changed=True, patience=patience)
        else:
            stop_cleanly_when_terminated()
            with search.TemporaryRole(session, bucket) as role:
                print(f"Created temporary role {role.name} in your account; it is deleted afterwards.",
                      file=sys.stderr)
                account = search.find_account(session, role.arn, bucket, key, region, progress)
    except (BotoCoreError, ClientError, RuntimeError) as exc:
        hint = f"\n{search.ROLE_HELP}" if not args.role_arn else ""
        raise ValueError(f"account search failed: {exc}{hint}") from exc
    print(f"AWS account ID: {account}", flush=True)
    command = ["aws", "-a", account] + (["--profile", args.profile] if args.profile else [])
    if args.no_prompt or not prompt.interactive():
        print(f"To scan it: ces {' '.join(command)}", file=sys.stderr)
        return 0
    if prompt.select(f"Scan the extracted AWS account ID {account}?", ["No", "Yes (only if you are authorized to)"]) == 0:
        return 0
    return main(command)


def stop_cleanly_when_terminated() -> None:
    """Make termination and Ctrl+Break unwind like Ctrl+C, so borrowed or temporary roles are undone."""
    def interrupt(*_):
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), interrupt)


def may_change_role(args, problem: Exception, bucket: str) -> bool:
    """Changing a role in the operator's account is done only when they say so."""
    if args.update_role:
        return True
    if args.no_prompt or not prompt.interactive():
        return False
    print(str(problem).splitlines()[0], file=sys.stderr)
    name = args.role_arn.split("/")[-1]
    return prompt.select(f"Temporarily change role {name} so it can read {bucket}? It is put back afterwards.",
                         ["No, leave the role as it is", "Yes (the change affects everything that uses the role)"]) == 1


def cleanup(provider, args) -> int:
    ctx = Context(args, modes.resolve(None), Store(), Wordlists(), [])
    if getattr(args, "login", None):
        provider.login(args)
    provider.cleanup(ctx)
    return 0


def main(argv: list[str] | None = None) -> int:
    providers = load_providers()
    argv = sys.argv[1:] if argv is None else argv
    args = build_parser(providers).parse_args(argv)
    args.argv = argv
    try:
        if args.command == "modules":
            for provider in providers.values():
                for cls in provider.modules:
                    used = {t for t in cls.tiers}
                    names = [n for n, (tiers, _) in modes.MODES.items() if n != "all" and used & tiers]
                    print(f"{cls.name:22} -m {','.join(names):24} {cls.description}")
            return 0
        if args.command == "wordlists":
            Wordlists().update()
            return 0
        if args.command == "s3-account":
            return s3_account(providers["aws"], args)
        if args.command in ("multicloud", "mc"):
            return scan_all(providers, args)
        if args.command == "cleanup":
            return cleanup(providers[args.provider], args)
        return scan(providers[args.command], args)
    except KeyboardInterrupt:
        return 130
    except (ValueError, WordlistError, OSError) as exc:
        print(f"ces: {exc}", file=sys.stderr)
        return 2
