"""Public resources AWS lets us query by owner account ID. Nothing is logged in the target account."""
from __future__ import annotations

from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import aws, region_note


def _ec2_console(region: str, view: str, item: str) -> str:
    return f"https://{region}.console.aws.amazon.com/ec2/home?region={region}#{view}:search={item}"


class PublicCatalog(Module):
    name = "aws.public-catalog"
    description = "public AMIs, EBS snapshots, FPGA images and endpoint services owned by the account"
    tiers = frozenset({Tier.QUIET})

    def run(self, ctx: Context) -> None:
        session = aws(ctx)
        region_note(ctx, session)
        jobs = [(kind, region) for region in session.regions() for kind in ("ami", "snapshot", "fpga", "vpce")]
        ctx.map(lambda job: getattr(self, f"_{job[0]}")(ctx, session, job[1]), jobs,
                resume_key=lambda job: f"{job[0]}:{job[1]}")

    def _found(self, ctx, service, resource, region, evidence, url="", details=None):
        ctx.add(Finding("aws", service, resource, access=Access.PUBLIC, attribution=Attribution.CONFIRMED,
                        evidence=evidence, region=region, url=url, details=details or {}, tier=Tier.QUIET))

    def _ami(self, ctx, session, region):
        pages = session.client("ec2", region).get_paginator("describe_images").paginate(
            Owners=[ctx.args.account_id], IncludeDeprecated=True, IncludeDisabled=True)
        for page in pages:
            for image in page["Images"]:
                if image.get("Public"):  # the operator may also see private images shared with them
                    self._found(ctx, "ec2-ami", image["ImageId"], region,
                                f"public AMI owned by the account: {image.get('Name', '')}",
                                _ec2_console(region, "Images:visibility=public-images;imageId", image["ImageId"]),
                                {"name": image.get("Name"), "created": image.get("CreationDate"),
                                 "deprecated": image.get("DeprecationTime"),
                                 "snapshots": [m["Ebs"].get("SnapshotId") for m in image.get("BlockDeviceMappings", []) if "Ebs" in m]})

    def _snapshot(self, ctx, session, region):
        pages = session.client("ec2", region).get_paginator("describe_snapshots").paginate(
            OwnerIds=[ctx.args.account_id], RestorableByUserIds=["all"])
        for page in pages:
            for snap in page["Snapshots"]:
                self._found(ctx, "ebs-snapshot", snap["SnapshotId"], region,
                            f"public snapshot, {snap.get('VolumeSize')} GiB: {snap.get('Description', '')}",
                            _ec2_console(region, "Snapshots:visibility=public;snapshotId", snap["SnapshotId"]),
                            {"description": snap.get("Description"), "size_gib": snap.get("VolumeSize"),
                             "started": str(snap.get("StartTime")), "encrypted": snap.get("Encrypted")})

    def _fpga(self, ctx, session, region):
        client = session.client("ec2", region)
        if not client.can_paginate("describe_fpga_images"):
            return
        try:
            for page in client.get_paginator("describe_fpga_images").paginate(Owners=[ctx.args.account_id]):
                for image in page["FpgaImages"]:
                    if image.get("Public"):
                        self._found(ctx, "ec2-fpga-image", image["FpgaImageId"], region,
                                    f"public FPGA image: {image.get('Name', '')}")
        except client.exceptions.ClientError as exc:
            if exc.response["Error"]["Code"] not in ("UnsupportedOperation", "InvalidAction"):
                raise

    def _vpce(self, ctx, session, region):
        pages = session.client("ec2", region).get_paginator("describe_vpc_endpoint_services").paginate(
            Filters=[{"Name": "owner", "Values": [ctx.args.account_id]}])
        for page in pages:
            for service in page.get("ServiceDetails", []):
                self._found(ctx, "vpc-endpoint-service", service["ServiceName"], region,
                            "endpoint service visible to your account",
                            details={"dns": service.get("PrivateDnsName")})
