"""GCP identifiers referenced by the target's site and DNS, handed to the other GCP modules."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Attribution
from ...core.webrefs import Reference, Website, carries_name
from .common import API_KEY, gcp


class GcpWebsite(Website):
    name = "gcp.website"
    cloud = "gcp"

    def check(self, ctx: Context, ref: Reference) -> None:
        known = gcp(ctx)
        source = f"the target's site ({ref.sources[0]})"
        attribution = Attribution.PROBABLE if carries_name(ref, ctx.seeds) else Attribution.UNVERIFIED
        if ref.kind == "gcs-bucket":
            known.buckets.setdefault(ref.value, source)
        elif ref.kind == "project":
            known.add_project(ref.value, attribution, source)
        elif ref.kind in ("firebase-database", "firebase-app"):
            text = ref.value if "://" in ref.value else f"https://{ref.value}"
            known.harvest(text, attribution, source)
        else:
            self.record(ctx, ref, ref.kind, ref.value, "address found", url=f"https://{ref.value}/")
