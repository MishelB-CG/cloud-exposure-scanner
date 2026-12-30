"""Running a vendor CLI's own interactive login. The tool never sees the password."""
from __future__ import annotations

import os
import shutil
import subprocess


class LoginError(ValueError):
    pass


def run(command: list[str], env: dict | None = None) -> None:
    """Run an interactive command in this terminal."""
    program = shutil.which(command[0])
    if not program:
        raise LoginError(f"'{command[0]}' is not installed or not on PATH")
    done = subprocess.run([program, *command[1:]], env={**os.environ, **(env or {})})
    if done.returncode:
        raise LoginError(f"login failed: '{' '.join(command)}' exited with status {done.returncode}")
