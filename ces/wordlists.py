"""Third-party wordlists: downloaded on demand, never stored in this repository."""
from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path

import httpx

from .seeds import CORE, NORMAL, QUICK, LEVELS

MANIFEST = Path(__file__).with_name("wordlists.toml")
CACHE = Path.home() / ".cache" / "cloud-exposure-scanner" / "wordlists"


class WordlistError(Exception):
    pass


class Wordlists:
    def __init__(self, cache: Path = CACHE, extra: list[str] | None = None, limit: int = 0,
                 manifest: Path = MANIFEST, level: int = NORMAL):
        self.level = level
        self.cache = Path(cache)
        self.extra = extra or []
        self.limit = limit
        self.manifest = tomllib.loads(manifest.read_text(encoding="utf-8"))

    def path(self, name: str) -> Path:
        return self.cache / f"{name}.txt"

    def fetch(self, name: str, client: httpx.Client) -> str:
        entry = self.manifest[name]
        response = client.get(entry["url"], follow_redirects=True)
        response.raise_for_status()
        digest = hashlib.sha256(response.content).hexdigest()
        if entry.get("sha256") and digest != entry["sha256"]:
            raise WordlistError(f"{name}: hash mismatch (got {digest})")
        self.cache.mkdir(parents=True, exist_ok=True)
        self.path(name).write_bytes(response.content)
        return digest

    def update(self, names: list[str] | None = None) -> None:
        with httpx.Client(timeout=30) as client:
            for name in names or list(self.manifest):
                self.fetch(name, client)
                print(f"  {name:22} {len(self._read(self.path(name))):6} lines  [{self.manifest[name]['license']}]")

    @staticmethod
    def _read(path: Path) -> list[str]:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return [line.strip() for line in lines if line.strip() and not line.startswith("#")]

    def selection(self, names) -> list[str]:
        """The named lists at this level: lists that `extends` one of them join at their `level`;
        quick leaves out those marked `large`.
        """
        chosen = [n for n in names if not (self.level == QUICK and self.manifest[n].get("large"))]
        chosen += [n for n, entry in self.manifest.items()
                   if entry.get("extends") in names and self.level >= LEVELS.index(entry["level"])]
        return chosen

    def load(self, *names: str, extra: bool = True) -> list[str]:
        """Union of the named lists (fetched if missing), then the user's -w files."""
        asked, names = names, self.selection(names)
        missing = [n for n in names if not self.path(n).exists()]
        if missing:
            with httpx.Client(timeout=30) as client:
                for name in missing:
                    self.fetch(name, client)
        words: dict[str, None] = {}
        for name in names:
            entries = self._read(self.path(name))
            words.update(dict.fromkeys(entries[: self.limit] if self.limit else entries))
        if self.level == QUICK and "mutations" in asked:
            words = dict.fromkeys(CORE[: self.limit] if self.limit else CORE)
        if extra:
            for custom in self.extra:
                words.update(dict.fromkeys(self._read(Path(custom))))
        return list(words)
