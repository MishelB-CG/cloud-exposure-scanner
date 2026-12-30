"""Anonymously readable container images on gcr.io and Artifact Registry. tags/list only: no pulls."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Tier
from ...core.module import Module
from .common import add, attributed, body, fetch, gcp, regions, unexpected

GCR_HOSTS = ("gcr.io", "us.gcr.io", "eu.gcr.io", "asia.gcr.io")
MULTI_REGIONS = ("us", "europe", "asia")
REPOSITORIES = ("cloud-run-source-deploy", "gcf-artifacts", "docker", "images", "containers", "app", "apps", "repo")
IMAGES = ("", "app", "api", "web", "backend", "frontend")  # "" asks the repository itself


class Registry(Module):
    name = "gcp.registry"
    description = "public images on gcr.io and Artifact Registry"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        known = gcp(ctx)
        places = list(MULTI_REGIONS) + regions(ctx)
        repositories = list(dict.fromkeys(list(REPOSITORIES) + ctx.seeds))
        images = list(dict.fromkeys(list(IMAGES) + ctx.seeds))
        jobs: dict[tuple, tuple] = {}  # (host, path) -> (attribution, source)
        for project, origin in known.candidates(ctx).items():
            for host in GCR_HOSTS:
                jobs[(host, project)] = origin
            if attributed(origin[0]):
                for place in places:
                    for repository in repositories:
                        for image in images:
                            path = "/".join(part for part in (project, repository, image) if part)
                            jobs[(f"{place}-docker.pkg.dev", path)] = origin
        ctx.note("registries: private and missing look the same; Artifact Registry repository and image names are "
                 "guessed, and only tried for attributed projects")
        ctx.debug(f"testing {len(jobs)} registry paths")
        ctx.map(lambda job: self.check(ctx, *job[0], *job[1]), list(jobs.items()),
                resume_key=lambda job: "/".join(job[0]))

    def check(self, ctx, host, path, attribution, source):
        url = f"https://{host}/v2/{path}/tags/list"
        response = fetch(ctx, url, "http:registry")
        if response.status_code == 401:  # Docker protocol: get an anonymous pull token, then ask again
            token = fetch(ctx, f"https://{host}/v2/token", "http:registry",
                          params={"service": host, "scope": f"repository:{path}:pull"})
            value = body(token).get("token") if token.status_code == 200 else None
            if not value:
                return
            response = fetch(ctx, url, "http:registry", headers={"Authorization": f"Bearer {value}"})
        if response.status_code in (400, 401, 403, 404):
            return
        if response.status_code != 200:
            raise unexpected(response, "registry")
        data = body(response)
        children, tags, manifests = data.get("child") or [], data.get("tags") or [], data.get("manifest") or {}
        if not (children or tags or manifests):
            return
        add(ctx, "container-registry", f"{host}/{path}", attribution,
            f"anonymous tags/list allowed ({len(children)} children, {len(tags)} tags); project ({source})",
            access=Access.PUBLIC, url=url, children=children[:50], tags=tags[:50])
