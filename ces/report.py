"""JSON, CSV and self-contained HTML reports."""
from __future__ import annotations

import csv
import html
import json
from collections import Counter
from pathlib import Path

from .core.models import Access, Attribution

COLUMNS = ["provider", "service", "region", "resource", "access", "attribution", "evidence", "url", "tier", "module", "found_at"]
_ACCESS_ORDER = [Access.PUBLIC, Access.AUTHENTICATED, Access.EXISTS, Access.PRIVATE]
_CONFIDENCE_ORDER = [Attribution.CONFIRMED, Attribution.PROBABLE, Attribution.UNVERIFIED]


def reportable(findings: list) -> list:
    """Drops resources proven to be someone else's; most exposed and most certain first."""
    kept = [f for f in findings if f.attribution != Attribution.MISMATCH]
    return sorted(kept, key=lambda f: (_ACCESS_ORDER.index(f.access), _CONFIDENCE_ORDER.index(f.attribution),
                                       f.service, f.region, f.resource))


def _csv_safe(value) -> str:
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def write(directory: Path, findings: list, meta: dict) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    rows = [f.to_dict() for f in reportable(findings)]
    paths = {kind: directory / f"findings.{kind}" for kind in ("json", "csv", "html")}
    paths["json"].write_text(json.dumps({"meta": meta, "findings": rows}, indent=2, default=str), encoding="utf-8")
    with paths["csv"].open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        writer.writerows([_csv_safe(row[c]) for c in COLUMNS] for row in rows)
    paths["html"].write_text(_html(rows, meta), encoding="utf-8")
    return paths


def _html(rows: list, meta: dict) -> str:
    e = lambda value: html.escape(str(value), quote=True)
    counts = Counter((r["access"], r["attribution"]) for r in rows)

    def link(row) -> str:
        if row["url"].startswith(("https://", "http://")):
            return f'<a href="{e(row["url"])}" rel="noreferrer noopener" target="_blank">{e(row["resource"])}</a>'
        return e(row["resource"])

    body = "".join(
        f'<tr class="{e(r["access"])}"><td>{e(r["provider"])}</td><td>{e(r["access"])}</td><td>{e(r["attribution"])}</td><td>{e(r["service"])}</td>'
        f'<td>{e(r["region"])}</td><td class="res">{link(r)}</td><td>{e(r["evidence"])}</td></tr>' for r in rows)
    summary = "".join(f"<li><b>{n}</b> {e(access)} / {e(conf)}</li>" for (access, conf), n in sorted(counts.items()))
    gaps = "".join(f"<li>{e(n)}</li>" for n in meta.get("notes", []) + meta.get("errors", []))
    header = "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in meta.items() if k not in ("notes", "errors"))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Cloud exposure report</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{{color-scheme:light dark}}
body{{font:14px/1.45 system-ui,sans-serif;margin:2rem}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #8886;padding:4px 8px;text-align:left;vertical-align:top}}
.res{{font-family:ui-monospace,monospace;word-break:break-all}}
tr.public td:nth-child(2){{font-weight:700;color:#d33}}
input{{padding:6px;width:min(30rem,100%)}}
</style></head><body>
<h1>Cloud exposure report</h1>
<p>These are the resources <b>discovered</b>. It is not a complete inventory of the account.</p>
<table>{header}</table>
<h2>Summary</h2><ul>{summary or "<li>No findings.</li>"}</ul>
<h2>Not checked or failed</h2><ul>{gaps or "<li>Nothing recorded.</li>"}</ul>
<h2>Findings ({len(rows)})</h2>
<input id="q" placeholder="filter">
<table><thead><tr><th>Cloud</th><th>Access</th><th>Attribution</th><th>Service</th><th>Region</th><th>Resource</th><th>Evidence</th></tr></thead>
<tbody id="t">{body}</tbody></table>
<script>
document.getElementById("q").addEventListener("input",function(){{
  var q=this.value.toLowerCase();
  document.querySelectorAll("#t tr").forEach(function(r){{r.hidden=r.textContent.toLowerCase().indexOf(q)<0}});
}});
</script></body></html>
"""
