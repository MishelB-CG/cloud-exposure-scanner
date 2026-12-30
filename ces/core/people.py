"""User names in the usual corporate formats, from a file of full names ("Dana Levi" per line)."""
from __future__ import annotations

import re
import unicodedata
from pathlib import Path


def formats(full_name: str) -> list[str]:
    plain = unicodedata.normalize("NFKD", full_name).encode("ascii", "ignore").decode()
    parts = re.findall(r"[a-z0-9]+", plain.lower())
    if len(parts) < 2:
        return parts
    first, last = parts[0], parts[-1]
    return list(dict.fromkeys([
        f"{first}.{last}", f"{first[0]}{last}", f"{first}{last}", first, f"{first}{last[0]}", f"{first}_{last}",
        f"{first[0]}.{last}", f"{first}-{last}", f"{last}.{first}", f"{last}{first[0]}", last,
    ]))


def usernames(path: str | None) -> list[str]:
    """Every format of every name, most common format first across all people."""
    if not path:
        return []
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    each = [formats(line) for line in lines if line.strip() and not line.startswith("#")]
    width = max((len(f) for f in each), default=0)
    return list(dict.fromkeys(f[i] for i in range(width) for f in each if i < len(f)))
