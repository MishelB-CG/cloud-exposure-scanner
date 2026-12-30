"""Cloud Storage buckets by project-derived, harvested and keyword names.

Only bucket metadata and testPermissions are requested: objects are never listed or read.
"""
from __future__ import annotations

from ... import seeds
from ...core.context import Context
from ...core.models import Access, Attribution, Tier
from ...core.module import Module
from .common import add, attributed, body, bucket_name, fetch, gcp, regions, stronger, unexpected

API = "https://storage.googleapis.com/storage/v1/b"
PERMISSIONS = ["storage.buckets.get", "storage.buckets.getIamPolicy", "storage.buckets.setIamPolicy",
               "storage.buckets.update", "storage.buckets.delete", "storage.objects.list", "storage.objects.get",
               "storage.objects.create", "storage.objects.update", "storage.objects.delete"]
# Only the project can create these (Google controls the domain), so the name proves the owner.
RESERVED = ("{}.appspot.com", "staging.{}.appspot.com", "{}.firebasestorage.app", "artifacts.{}.appspot.com",
            "us.artifacts.{}.appspot.com", "eu.artifacts.{}.appspot.com", "asia.artifacts.{}.appspot.com")
BY_ID = ("{}", "{}_cloudbuild")
BY_ID_REGION = ("run-sources-{}-{}",)
BY_NUMBER_REGION = ("gcf-sources-{}-{}", "gcf-v2-sources-{}-{}", "gcf-v2-uploads-{}.{}.cloudfunctions.appspot.com")


def candidates(ctx: Context, places: list[str]) -> dict:
    """name -> (attribution, evidence, project number the bucket should have or "")."""
    known = gcp(ctx)
    out: dict[str, tuple] = {}

    def keep(name: str, attribution: str, evidence: str, number: str = "") -> None:
        if bucket_name(name) and (name not in out or stronger(attribution, out[name][0])):
            out[name] = (attribution, evidence, number)

    def cap(attribution: str) -> str:
        """A name anyone could register is never more than probable without provider data."""
        return Attribution.PROBABLE if attributed(attribution) else Attribution.UNVERIFIED

    for project, (attribution, source) in known.candidates(ctx).items():
        number = known.number_of.get(project, "")
        for template in RESERVED:
            keep(template.format(project), attribution, f"default bucket of project {project} ({source})", number)
        derived = [t.format(project) for t in BY_ID]
        if attributed(attribution):
            derived += [t.format(project, r) for t in BY_ID_REGION for r in places]
        for name in derived:
            keep(name, cap(attribution), f"name derived from project {project} (names can be squatted)", number)
    for number, (attribution, source) in known.attributed_numbers().items():
        for template in BY_NUMBER_REGION:
            for region in places:
                keep(template.format(number, region), cap(attribution),
                     f"name contains project number {number} (names can be squatted)", number)
    for name, source in known.buckets.items():
        keep(name, Attribution.PROBABLE, f"referenced by {source}")
    for name in seeds.domain_names(getattr(ctx.args, "domain", [])):
        if "." in name:  # only a verified owner of the domain can create such a bucket
            keep(name, Attribution.PROBABLE, "named after the domain; only its verified owner can create it")
        else:
            keep(name, Attribution.UNVERIFIED, "name match only")
    mutations = ctx.words("gcp_bucket_mutations", "mutations")
    ids = known.attributed_projects()
    for name in seeds.permute(ctx.seeds, mutations, bucket_name, level=ctx.level):
        match = next((p for p in ids if p in name), None)
        if match:
            keep(name, Attribution.PROBABLE, f"name contains project ID {match} (names can be squatted)")
        else:
            keep(name, Attribution.UNVERIFIED, "name match only")
    return out


class Buckets(Module):
    name = "gcp.storage"
    description = "Cloud Storage buckets by derived and keyword names, with anonymous permission test"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        items = candidates(ctx, regions(ctx))
        ctx.note("a bucket's owner is visible only if its metadata is public; other keyword matches stay 'unverified'")
        ctx.debug(f"testing {len(items)} bucket names")
        ctx.map(lambda item: self.check(ctx, item[0], *item[1]), list(items.items()),
                resume_key=lambda item: item[0])

    def check(self, ctx: Context, name: str, attribution: str, evidence: str, expected: str) -> None:
        meta = fetch(ctx, f"{API}/{name}", "http:gcs")
        if meta.status_code in (400, 404):  # 400: not a possible bucket name
            return
        if meta.status_code not in (200, 401, 403):
            raise unexpected(meta, "Cloud Storage")
        tested = fetch(ctx, f"{API}/{name}/iam/testPermissions", "http:gcs",
                       params=[("permissions", p) for p in PERMISSIONS])
        if tested.status_code == 404:
            return
        if tested.status_code not in (200, 401, 403):
            raise unexpected(tested, "testPermissions")
        granted = body(tested).get("permissions", []) if tested.status_code == 200 else []

        details = {"permissions": granted} if granted else {}
        owner = str(body(meta).get("projectNumber", "")) if meta.status_code == 200 else ""
        if owner:
            details["project_number"] = owner
            known = gcp(ctx).numbers.get(owner)
            if known and stronger(known[0], Attribution.UNVERIFIED):
                attribution, evidence = known[0], f"bucket metadata shows target project number {owner}"
            elif expected and owner != expected:
                attribution, evidence = Attribution.MISMATCH, f"bucket belongs to project number {owner}"
        public = bool(granted) or meta.status_code == 200
        allowed = ("anonymous: " + ", ".join(p.removeprefix("storage.") for p in granted) + "; ") if granted else (
            "metadata readable anonymously; " if public else "")
        add(ctx, "gcs-bucket", name, attribution, allowed + evidence,
            access=Access.PUBLIC if public else Access.PRIVATE, url=f"https://storage.googleapis.com/{name}", **details)
