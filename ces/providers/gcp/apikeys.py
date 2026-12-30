"""Web API keys found in the target's own material: which project do they belong to?

One Identity Toolkit getProjectConfig call per key. It counts against the key owner's quota.
Keys are masked in findings and hashed in the resume state.
"""
from __future__ import annotations

import hashlib
import re

from ...core.context import Context
from ...core.models import Access, Attribution, Tier
from ...core.module import Module
from .common import add, body, fetch, gcp, project_id, unexpected
from .projects import record

URL = "https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig"
_CONSUMER = re.compile(r"""(?:projects/|project(?: number)? )(\d{6,15})""")


def mask(key: str) -> str:
    return f"{key[:6]}...{key[-4:]}"


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class ApiKeys(Module):
    name = "gcp.apikeys"
    description = "project number and authorized domains of harvested API keys (uses their quota)"
    tiers = frozenset({Tier.INTRUSIVE})

    def run(self, ctx: Context) -> None:
        keys = gcp(ctx).keys
        if not keys:
            ctx.note("no API key harvested: give app configs or JavaScript with --seed-file")
            return
        ctx.map(lambda item: self.check(ctx, *item), list(keys.items()), resume_key=lambda item: _digest(item[0]))

    def check(self, ctx: Context, key: str, source: str) -> None:
        response = fetch(ctx, URL, "http:identitytoolkit", params={"key": key})
        data = body(response)
        number, domains = "", []
        if response.status_code == 200:
            number = str(data.get("projectId", ""))
            domains = [str(d) for d in data.get("authorizedDomains", [])]
            state = "key accepted"
        elif response.status_code in (400, 403):
            if "API key not valid" in response.text or "API key expired" in response.text:
                return
            found = _CONSUMER.search(response.text)  # refusals often name the key's project
            number = found.group(1) if found else ""
            state = f"key refused for this API: {str(data.get('error', {}).get('message', ''))[:120]}"
        else:
            raise unexpected(response, "Identity Toolkit")

        known = gcp(ctx)
        attribution = Attribution.PROBABLE
        listed = [d for d in domains for t in ctx.args.domain if d == t or d.endswith(f".{t}")]
        if number in known.numbers and known.numbers[number][0] == Attribution.CONFIRMED:
            attribution = Attribution.CONFIRMED
        evidence = f"found in {source}; {state}"
        if listed:
            evidence += f"; authorizes target domain {listed[0]}"
        if number.isdigit():
            known.add_number(number, attribution, f"API key from {source}")
            evidence += f"; project number {number}"
        for domain in domains:
            name = domain.removesuffix(".firebaseapp.com")
            if name != domain and project_id(name):
                known.add_project(name, attribution, f"authorized domain of an API key from {source}", number)
                record(ctx, name, known.projects[name][1])
        add(ctx, "gcp-api-key", mask(key), attribution, evidence, access=Access.EXISTS, tier=Tier.INTRUSIVE,
            project_number=number, authorized_domains=domains)
