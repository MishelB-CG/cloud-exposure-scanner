"""The files a script would load, read from its text. Nothing is ever executed.

A browser finds a script tree by running it. Here it is followed the way bundlers write it down:
import statements, lists of file names, webpack's chunk tables and source maps.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import urljoin, urlsplit

_PATH = r"[\w\-./~@\[\]]{1,200}\.(?:m?js|cjs)"
# import "x", from "x", import("x"), and any quoted file name (preload lists, manifests)
IMPORT = re.compile(rf"""(?:\bimport\s*\(\s*|\bfrom\s*|\bimport\s*)["'](\.{{0,2}}/[^"'\s]{{1,200}})["']""")
NAMED = re.compile(rf"""["'`]({_PATH})(?:\?[\w=&.\-]{{0,80}})?["'`]""")
# webpack: "static/js/"+({1:"vendor"}[e]||e)+"."+{1:"a1b2"}[e]+".chunk.js"
CHUNKS = re.compile(r'"(?P<prefix>[^"\n]{0,100})"\s*\+\s*(?:\(\{(?P<names>[^{}]{0,20000})\}\[\w+\]\s*\|\|\s*\w+\)|\w+)'
                    r'\s*\+\s*"(?P<sep>[^"\n]{0,5})"\s*\+\s*\{(?P<hashes>[^{}]{1,40000})\}\[\w+\]\s*\+\s*'
                    r'"(?P<suffix>[^"\n]{0,30}js)"')
ENTRY = re.compile(r'(?:"([^"]{1,80})"|([\w\-]{1,80}))\s*:\s*"([^"]{0,80})"')
SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S{1,2000000})\s*$", re.M)


def _table(text: str) -> dict:
    return {quoted or bare: value for quoted, bare, value in ENTRY.findall(text or "")}


def _resolve(path: str, script_url: str) -> list[str]:
    """Where a path written inside a script may point. Bundlers use more than one base."""
    if path.startswith(("http://", "https://", "//", "/", "./", "../")):
        return [urljoin(script_url, path)]
    first = path.split("/")[0]
    here = urlsplit(script_url).path
    if "/" in path and f"/{first}/" in here:  # "static/js/x.js" seen from /app/static/js/main.js
        return [urljoin(script_url, here[: here.index(f"/{first}/") + 1] + path)]
    return list(dict.fromkeys([urljoin(script_url, path), urljoin(script_url, "/" + path)]))


def references(text: str, script_url: str) -> list[str]:
    paths: dict[str, None] = dict.fromkeys(IMPORT.findall(text))
    paths.update(dict.fromkeys(p for p in NAMED.findall(text) if "/" in p))
    for match in CHUNKS.finditer(text):
        names = _table(match["names"])
        for chunk, digest in _table(match["hashes"]).items():
            paths[f"{match['prefix']}{names.get(chunk, chunk)}{match['sep']}{digest}{match['suffix']}"] = None
    found: dict[str, None] = {}
    for path in paths:
        if "node_modules/" not in path:
            try:
                found.update(dict.fromkeys(_resolve(path, script_url)))
            except ValueError:
                pass
    return [url for url in found if url != script_url]


def source_map(text: str, script_url: str) -> tuple[str, str]:
    """(address of the map, '') or ('', content of an inline map), from the script's last marker."""
    markers = SOURCE_MAP.findall(text)
    if not markers:
        return "", ""
    where = markers[-1]
    if where.startswith("data:"):
        try:
            return "", base64.b64decode(where.split(",", 1)[1]).decode("utf-8", "replace")
        except (IndexError, binascii.Error, ValueError):
            return "", ""
    try:
        return urljoin(script_url, where), ""
    except ValueError:
        return "", ""


def original_sources(content: str) -> list[str]:
    """The target's own source files held in a source map; bundled packages are left out."""
    try:
        data = json.loads(content)
        names, contents = data.get("sources") or [], data.get("sourcesContent") or []
        return [body for name, body in zip(names, contents)
                if isinstance(body, str) and "node_modules" not in str(name)]
    except (ValueError, AttributeError, TypeError, RecursionError):
        return []
