"""Public resources with no owner filter: list everything public, keep the target's."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import aws, region_note


class PublicShared(Module):
    name = "aws.public-shared"
    description = "public RDS/Aurora/DocumentDB/Neptune snapshots and SSM documents"
    tiers = frozenset({Tier.QUIET})

    def run(self, ctx: Context) -> None:
        session = aws(ctx)
        region_note(ctx, session)
        jobs = [(kind, region) for region in session.regions() for kind in ("db", "cluster", "ssm")]
        ctx.map(lambda job: getattr(self, f"_{job[0]}")(ctx, session, job[1]), jobs,
                resume_key=lambda job: f"{job[0]}:{job[1]}")

    def _snapshots(self, ctx, session, region, operation, key, arn_field, service):
        paginator = session.client("rds", region).get_paginator(operation)
        marker = f":{ctx.args.account_id}:"
        for page in paginator.paginate(SnapshotType="public", IncludePublic=True):
            for snap in page[key]:
                arn = snap.get(arn_field, "")
                if marker in arn:
                    ctx.add(Finding("aws", service, arn, access=Access.PUBLIC, attribution=Attribution.CONFIRMED,
                                    evidence=f"public {snap.get('Engine', '')} snapshot", region=region, tier=Tier.QUIET,
                                    details={"created": str(snap.get("SnapshotCreateTime"))}))

    def _db(self, ctx, session, region):
        self._snapshots(ctx, session, region, "describe_db_snapshots", "DBSnapshots", "DBSnapshotArn", "rds-snapshot")

    def _cluster(self, ctx, session, region):
        self._snapshots(ctx, session, region, "describe_db_cluster_snapshots", "DBClusterSnapshots",
                        "DBClusterSnapshotArn", "rds-cluster-snapshot")

    def _ssm(self, ctx, session, region):
        paginator = session.client("ssm", region).get_paginator("list_documents")
        for page in paginator.paginate(Filters=[{"Key": "Owner", "Values": ["Public"]}],
                                       PaginationConfig={"PageSize": 50}):
            for doc in page["DocumentIdentifiers"]:
                if doc.get("Owner") == ctx.args.account_id:
                    name = doc["Name"]
                    arn = name if name.startswith("arn:") else f"arn:aws:ssm:{region}:{ctx.args.account_id}:document/{name}"
                    ctx.add(Finding("aws", "ssm-document", arn, access=Access.PUBLIC, attribution=Attribution.CONFIRMED,
                                    evidence=f"public {doc.get('DocumentType', '')} document", region=region, tier=Tier.QUIET))
