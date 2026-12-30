"""Module and provider contracts.

A provider package exposes PROVIDER (a Provider). Each check is a Module subclass in its own
file, listed in that provider's MODULES in run order.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Callable

from .context import Context
from .models import Tier


class Module:
    name: str = ""                      # "<provider>.<check>"
    description: str = ""
    tiers: frozenset = frozenset({Tier.QUIET})   # tiers this module can act in

    def run(self, ctx: Context) -> None:
        raise NotImplementedError


@dataclass
class Provider:
    name: str
    help: str
    add_arguments: Callable[[argparse.ArgumentParser], None]
    # Validates arguments (raise ValueError) and returns the target identifiers given, e.g.
    # {"account_id": "..."}. Used for scope enforcement and the output folder name.
    targets: Callable[[argparse.Namespace], dict]
    modules: list                        # Module subclasses, in run order
    # Extra keyword seeds derived from the target, e.g. labels of a domain.
    seeds: Callable[[argparse.Namespace], list] = lambda args: []
    # Removes anything left behind in the operator's own cloud account.
    cleanup: Callable[[Context], None] | None = None
    # --login: signs the operator in and returns a function that undoes it (or None).
    login: Callable | None = None
    login_methods: tuple = ()
    login_for: tuple = ()               # module names that use the session; empty means all of them
    needs_login: tuple = ()             # module names that cannot run without it
    login_labels: dict = field(default_factory=dict)  # method -> (menu text, program it needs or "")
    credentials_given: Callable = lambda args: False  # the command line names credentials to use
    has_session: Callable = lambda args: False        # an existing signed-in session can be picked up
