"""Firebase Hosting, Realtime Database, Firestore and Cloud Storage for Firebase.

Each probe asks only "am I allowed": database answers are discarded unread, and the Firestore and
Storage probes look under a random name, so no document or object name comes back.
"""
from __future__ import annotations

import uuid

from ...core.context import Context
from ...core.models import Access, Tier
from ...core.module import Module
from .common import add, body, fetch, gcp, unexpected

KEY = "http:firebase"
RTDB_REGIONS = ("europe-west1", "asia-southeast1")  # us-central1 uses firebaseio.com


class Firebase(Module):
    name = "gcp.firebase"
    description = "Firebase Hosting, Realtime Database, Firestore and Storage rules"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        known = gcp(ctx)
        probe = f"ces-probe-{uuid.uuid4().hex[:12]}"
        jobs: dict[tuple, tuple] = {}  # (kind, address) -> (attribution, evidence)
        for project, (attribution, source) in known.candidates(ctx).items():
            origin = (attribution, f"project {project} ({source})")
            jobs[("hosting", project)] = origin
            jobs[("firestore", project)] = origin
            for url in ([f"https://{project}-default-rtdb.firebaseio.com", f"https://{project}.firebaseio.com"]
                        + [f"https://{project}-default-rtdb.{r}.firebasedatabase.app" for r in RTDB_REGIONS]):
                jobs[("database", url)] = origin
            for suffix in ("appspot.com", "firebasestorage.app"):
                jobs[("files", f"{project}.{suffix}")] = origin
        for url, (attribution, source) in known.databases.items():
            jobs[("database", url)] = (attribution, f"referenced by {source}")
        for bucket, source in known.buckets.items():
            jobs.setdefault(("files", bucket), ("probable", f"referenced by {source}"))
        ctx.note("Firestore and Storage rules that allow only particular paths are not detected")
        ctx.map(lambda job: getattr(self, f"_{job[0][0]}")(ctx, job[0][1], probe, *job[1]), list(jobs.items()),
                resume_key=lambda job: "/".join(job[0]))

    def _hosting(self, ctx, project, probe, attribution, evidence):
        url = f"https://{project}.web.app/"
        response = fetch(ctx, url, KEY)
        if response.status_code == 404 and "Site Not Found" in response.text:
            return
        if response.status_code >= 500:
            raise unexpected(response, "Firebase Hosting")
        add(ctx, "firebase-hosting", f"{project}.web.app", attribution, f"site is served; {evidence}",
            access=Access.PUBLIC, url=url)

    def _database(self, ctx, url, probe, attribution, evidence):
        response = fetch(ctx, f"{url}/.json", KEY, params={"shallow": "true"})
        status = response.status_code  # the body is never looked at beyond the status
        if status == 404:
            return
        if status == 200:
            access, state = Access.PUBLIC, "anonymous read of the root is allowed"
        elif status == 401:
            access, state = Access.PRIVATE, "database exists, anonymous read denied"
        elif status in (402, 423):
            access, state = Access.EXISTS, "database exists but is disabled or locked"
        else:
            raise unexpected(response, "Realtime Database")
        add(ctx, "firebase-database", url, attribution, f"{state}; {evidence}", access=access, url=f"{url}/")

    def _firestore(self, ctx, project, probe, attribution, evidence):
        url = f"https://firestore.googleapis.com/v1/projects/{project}/databases/(default)/documents"
        response = fetch(ctx, f"{url}/{probe}", KEY, params={"pageSize": "1"})
        status, message = response.status_code, response.text
        if status == 404:
            return
        if status == 200:
            access, state = Access.PUBLIC, "rules allow anonymous reads of any collection"
        elif status == 403 and "Missing or insufficient permissions" in message:
            access, state = Access.PRIVATE, "database exists, rules deny anonymous reads"
        elif status == 403 and any(text in message for text in
                                   ("Permission denied on the service", "SERVICE_DISABLED", "has not been used", "Permission denied on resource project",
                                    "CONSUMER_INVALID")):
            return
        elif status == 400 and "Datastore Mode" in message:
            access, state = Access.EXISTS, "database exists in Datastore mode"
        else:
            raise unexpected(response, "Firestore")
        add(ctx, "firestore", f"projects/{project}/databases/(default)", attribution, f"{state}; {evidence}",
            access=access, url=url)

    def _files(self, ctx, bucket, probe, attribution, evidence):
        url = f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o"
        response = fetch(ctx, url, KEY, params={"prefix": f"{probe}/", "delimiter": "/", "maxResults": "1"})
        status = response.status_code
        if status == 404:
            return
        if status == 200:
            access, state = Access.PUBLIC, "Storage rules allow anonymous listing"
        elif status == 403:
            access, state = Access.PRIVATE, "bucket is used by Firebase, rules deny anonymous listing"
        elif status == 400 and "rules_version" in response.text:
            access, state = Access.EXISTS, "version 1 rules: listing is off, object access not tested"
        elif status in (402, 412):
            access, state = Access.EXISTS, str(body(response).get("error", {}).get("message", "not usable"))[:100]
        else:
            raise unexpected(response, "Firebase Storage")
        add(ctx, "firebase-storage", bucket, attribution, f"{state}; {evidence}", access=access, url=url)
