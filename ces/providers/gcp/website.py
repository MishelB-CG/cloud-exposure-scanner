"""GCP identifiers referenced by the target's site and DNS, handed to the other GCP modules."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Attribution
from ...core.webrefs import Reference, Website, carries_name, shown
from .common import gcp


class GcpWebsite(Website):
    name = "gcp.website"
    cloud = "gcp"

    def check(self, ctx: Context, ref: Reference) -> None:
        known = gcp(ctx)
        source = f"the target's site ({ref.sources[0]})"
        attribution = Attribution.PROBABLE if carries_name(ref, ctx.seeds) else Attribution.UNVERIFIED
        if ref.kind == "api-key":
            known.keys.setdefault(ref.value, source)  # gcp.apikeys looks up its project in intrusive mode
            self.record(ctx, ref, "api-key", shown(ref.kind, ref.value),
                        "Google API key in client code (may be meant to be public; check its restrictions)")
        elif ref.kind == "service-account-key":
            self.record(ctx, ref, "exposed-credential", f"service account key {shown(ref.kind, ref.value)}",
                        "a service account PRIVATE KEY appears to be published; revoke it (never used here)",
                        access=Access.PUBLIC)
        elif ref.kind == "gcs-bucket":
            known.buckets.setdefault(ref.value, source)
        elif ref.kind == "project":
            known.add_project(ref.value, attribution, source)
        elif ref.kind in ("firebase-database", "firebase-app"):
            text = ref.value if "://" in ref.value else f"https://{ref.value}"
            known.harvest(text, attribution, source)
        elif ref.kind == "looker-report":
            self.record(ctx, ref, ref.kind, ref.value, "report linked from the site; open it to see if it needs a login",
                        url=f"https://lookerstudio.google.com/reporting/{ref.value}")
        else:
            self.record(ctx, ref, ref.kind, ref.value, "address found", url=f"https://{ref.value}/")
