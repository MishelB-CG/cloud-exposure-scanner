"""Findings and the vocabulary used to describe them."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import IntEnum


class Tier(IntEnum):
    QUIET = 0        # the target should see nothing
    VISIBLE = 1      # may appear in the target's logs
    INTRUSIVE = 2    # reveals the operator, runs target code, uses target quota
    THIRDPARTY = 3   # sends the target's identifiers to an outside service


class Attribution:
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    UNVERIFIED = "unverified"
    MISMATCH = "mismatch"


class Access:
    PUBLIC = "public"                # usable anonymously or by any cloud principal
    AUTHENTICATED = "authenticated"  # any signed-in principal of that provider
    PRIVATE = "private"              # exists, access denied
    EXISTS = "exists"                # exists, access not determined


@dataclass
class Finding:
    provider: str
    service: str
    resource: str                    # ARN, URL, ID or name that identifies it
    access: str = Access.EXISTS
    attribution: str = Attribution.UNVERIFIED
    evidence: str = ""
    region: str = ""
    url: str = ""
    module: str = ""                 # filled in by the context
    tier: int = Tier.QUIET
    details: dict = field(default_factory=dict)
    found_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    @property
    def key(self) -> str:
        return f"{self.provider}|{self.service}|{self.region}|{self.resource}"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["tier"] = Tier(self.tier).name.lower()
        return data
