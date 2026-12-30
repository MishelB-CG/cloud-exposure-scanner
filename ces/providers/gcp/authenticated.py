"""What can ANY signed-in Google identity do? (grants to allAuthenticatedUsers)

Uses the operator's own credentials, so the target's logs can show who asked. Only list and
testIamPermissions calls: nothing is pulled, published, queried or read.
"""
from __future__ import annotations

import dataclasses
from typing import Callable

from ...core.context import Context, ModuleAbort
from ...core.models import Access, Tier
from ...core.module import Module
from .common import add, attributed, body, fetch, gcp, in_scope, unexpected
from .storage import API as STORAGE, PERMISSIONS

SCOPE = "https://www.googleapis.com/auth/cloud-platform"
NAMES = ("events", "logs", "notifications", "messages", "tasks", "jobs", "data", "ingest", "default")
TOPIC_PERMISSIONS = ["pubsub.topics.get", "pubsub.topics.publish", "pubsub.topics.attachSubscription",
                     "pubsub.topics.getIamPolicy"]
SUBSCRIPTION_PERMISSIONS = ["pubsub.subscriptions.get", "pubsub.subscriptions.consume",
                            "pubsub.subscriptions.getIamPolicy"]
RESOURCE_MANAGER = "https://cloudresourcemanager.googleapis.com/v1"
PROJECT_PERMISSIONS = ["resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy",
                       "storage.buckets.list", "compute.instances.list", "iam.serviceAccounts.list",
                       "bigquery.datasets.get", "cloudfunctions.functions.list", "run.services.list",
                       "secretmanager.secrets.list"]
ORGANIZATION_PERMISSIONS = ["resourcemanager.organizations.get", "resourcemanager.projects.list",
                            "resourcemanager.folders.list"]
SECRET_NAMES = ("api-key", "apikey", "db-password", "database-url", "token", "secret", "credentials",
                "service-account", "jwt-secret", "config", "env", "prod", "dev")
DATASET_NAMES = ("analytics", "data", "logs", "events", "reporting", "warehouse", "staging", "prod", "dev", "billing")
QUEUE_REGIONS = ("us-central1",)
# The operator's side is misconfigured: says nothing about the target.
OPERATOR_PROBLEMS = ("SERVICE_DISABLED", "accessNotConfigured", "has not been used", "USER_PROJECT_DENIED",
                     "ACCESS_TOKEN_SCOPE_INSUFFICIENT", "requires a quota project")


def operator_headers(path: str | None, quota_project: str | None = None) -> dict:
    """Authorization headers from --credentials, else Application Default Credentials."""
    import google.auth
    from google.auth.transport.requests import Request

    if path:
        credentials, _ = google.auth.load_credentials_from_file(path, scopes=[SCOPE])
    else:
        credentials, _ = google.auth.default(scopes=[SCOPE])
    credentials.refresh(Request())
    headers = {"Authorization": f"Bearer {credentials.token}"}
    quota = quota_project or getattr(credentials, "quota_project_id", None)
    if quota:
        headers["x-goog-user-project"] = quota
    return headers


class Authenticated(Module):
    name = "gcp.authenticated"
    description = "access open to any Google identity: buckets, BigQuery, Pub/Sub, images (reveals you)"
    tiers = frozenset({Tier.INTRUSIVE})
    headers_factory: Callable = staticmethod(operator_headers)

    def run(self, ctx: Context) -> None:
        known = gcp(ctx)
        buckets = [f for f in ctx.store.findings() if f.provider == "gcp" and f.service == "gcs-bucket"
                   and f.access == Access.PRIVATE and attributed(f.attribution)]
        projects = in_scope(ctx, known.attributed_projects())
        org = getattr(ctx.args, "org_id", None)
        if not (buckets or projects or org):
            ctx.note("not checked: no bucket or project attributed to the target (keyword guesses are never probed "
                     "with your identity)")
            return
        try:
            self.headers = self.headers_factory(ctx.args.credentials,
                                                getattr(ctx.args, "quota_project", None))
        except Exception as exc:  # google-auth raises many unrelated types
            raise ModuleAbort(f"no usable Google credentials ({type(exc).__name__}); pass --login or --credentials") from exc
        ctx.warn("probing with YOUR Google identity; it can appear in the target's audit logs")
        ctx.note("authenticated results overstate exposure if your identity has its own role in the target")

        ids = dict.fromkeys(list(ctx.seeds) + list(NAMES))
        jobs = [("bucket", f.resource, "") for f in buckets]
        if org:
            jobs.append(("organization", org, ""))
        for project in projects:
            jobs += [("access", project, ""), ("datasets", project, ""), ("images", project, "")]
            jobs += [(kind, project, name) for kind in ("topics", "subscriptions") for name in ids
                     if len(name) >= 3 and name[0].isalpha()]
            jobs += [("secret", project, n) for n in dict.fromkeys([*SECRET_NAMES, *ctx.seeds])]
            jobs += [("queue", project, f"{region}/{name}") for region in ctx.args.region or QUEUE_REGIONS
                     for name in dict.fromkeys(["default", *ctx.seeds])]
            jobs += [("dataset", project, n.replace("-", "_")) for n in dict.fromkeys([*DATASET_NAMES, *ctx.seeds])]
        by_name = {f.resource: f for f in buckets}

        def run_job(job):
            kind, target, name = job
            if kind == "bucket":
                self.bucket(ctx, by_name[target])
            elif kind == "access":
                self.iam(ctx, "gcp-project-access", f"projects/{target}", PROJECT_PERMISSIONS, projects[target])
            elif kind == "organization":
                self.iam(ctx, "gcp-org-access", f"organizations/{target}", ORGANIZATION_PERMISSIONS,
                         ("confirmed", "given with --org-id"))
            elif kind in ("datasets", "images"):
                getattr(self, f"_{kind}")(ctx, target, projects[target])
            elif kind == "secret":
                self.permissions(ctx, "secret", f"https://secretmanager.googleapis.com/v1/projects/{target}/secrets/{name}",
                                 f"projects/{target}/secrets/{name}", ["secretmanager.versions.access"], projects[target])
            elif kind == "queue":
                region, _, queue = name.partition("/")
                resource = f"projects/{target}/locations/{region}/queues/{queue}"
                self.permissions(ctx, "task-queue", f"https://cloudtasks.googleapis.com/v2/{resource}", resource,
                                 ["cloudtasks.tasks.create"], projects[target])
            elif kind == "dataset":
                url = f"https://bigquery.googleapis.com/bigquery/v2/projects/{target}/datasets/{name}"
                if self.call(ctx, url):
                    self.report(ctx, "bigquery-dataset", f"{target}:{name}", target, projects[target],
                                "dataset metadata readable", url)
            else:
                self.pubsub(ctx, kind, target, name, projects[target])

        ctx.map(run_job, jobs, resume_key=lambda job: "/".join(job))

    def call(self, ctx, url, method="GET", **kwargs) -> dict | None:
        """Parsed answer, or None if the target refused or has no such thing."""
        response = fetch(ctx, url, "http:gcp-auth", method=method, headers=self.headers, **kwargs)
        if response.status_code == 200:
            return body(response)
        if any(text in response.text for text in OPERATOR_PROBLEMS):
            raise RuntimeError(f"{url.split('/')[2]}: not checked, the API or quota project of your credentials "
                               "is not set up")
        if response.status_code == 401:
            raise ModuleAbort("Google rejected your credentials")
        if response.status_code in (400, 403, 404):
            return None
        raise unexpected(response, url.split("/")[2])

    def iam(self, ctx, service, resource, wanted, origin):
        """Which of these permissions any Google identity holds on the project or organization itself."""
        url = f"{RESOURCE_MANAGER}/{resource}:testIamPermissions"
        granted = (self.call(ctx, url, "POST", json={"permissions": wanted}) or {}).get("permissions", [])
        if granted:
            add(ctx, service, resource, origin[0], f"any Google identity holds: {', '.join(granted)} ({origin[1]})",
                access=Access.AUTHENTICATED, url=url, tier=Tier.INTRUSIVE)

    def permissions(self, ctx, service, url, resource, wanted, origin):
        """Asks which permissions any Google identity holds; nothing is read or created."""
        granted = (self.call(ctx, f"{url}:testIamPermissions", "POST", json={"permissions": wanted}) or {}) \
            .get("permissions", [])
        if granted:
            self.report(ctx, service, resource, resource.split("/")[1], origin, ", ".join(granted), url)

    def bucket(self, ctx, finding):
        data = self.call(ctx, f"{STORAGE}/{finding.resource}/iam/testPermissions",
                         params=[("permissions", p) for p in PERMISSIONS])
        granted = (data or {}).get("permissions", [])
        if granted:
            ctx.add(dataclasses.replace(
                finding, access=Access.AUTHENTICATED, tier=Tier.INTRUSIVE, module=self.name,
                evidence=f"any Google identity: {', '.join(granted)}; {finding.evidence}",
                details={**finding.details, "permissions": granted}))

    def _datasets(self, ctx, project, origin):
        url = f"https://bigquery.googleapis.com/bigquery/v2/projects/{project}/datasets"
        for dataset in (self.call(ctx, url, params={"maxResults": "50"}) or {}).get("datasets", []):
            name = dataset.get("datasetReference", {}).get("datasetId", "")
            self.report(ctx, "bigquery-dataset", f"{project}:{name}", project, origin, "dataset listed", url)

    def _images(self, ctx, project, origin):
        url = f"https://compute.googleapis.com/compute/v1/projects/{project}/global/images"
        for image in (self.call(ctx, url, params={"maxResults": "50"}) or {}).get("items", []):
            self.report(ctx, "compute-image", f"{project}/{image.get('name', '')}", project, origin,
                        "image listed", url)

    def pubsub(self, ctx, kind, project, name, origin):
        resource = f"projects/{project}/{kind}/{name}"
        url = f"https://pubsub.googleapis.com/v1/{resource}:testIamPermissions"
        wanted = TOPIC_PERMISSIONS if kind == "topics" else SUBSCRIPTION_PERMISSIONS
        granted = (self.call(ctx, url, "POST", json={"permissions": wanted}) or {}).get("permissions", [])
        if granted:
            self.report(ctx, f"pubsub-{kind[:-1]}", resource, project, origin, ", ".join(granted), url)

    def report(self, ctx, service, resource, project, origin, what, url):
        add(ctx, service, resource, origin[0], f"any Google identity: {what}; project {project} ({origin[1]})",
            access=Access.AUTHENTICATED, url=url, tier=Tier.INTRUSIVE)
