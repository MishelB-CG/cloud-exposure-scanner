"""Account-scoped resources found by name. The account ID is part of the address, so hits are the target's.

What a miss means differs per service (measured against live AWS):
  SQS      an anonymous request tells 'missing' from 'private'
  SNS/ECR/Lambda layers  both look the same, so only publicly permitted ones are found
"""
from __future__ import annotations

from botocore.exceptions import ClientError

from ... import seeds
from ...seeds import DEEP
from ...core.context import Context
from ...core.models import Access, Attribution, Finding, Tier
from ...core.module import Module
from .common import anonymous, aws, error_code, region_note, regions, public_regions

_queue = seeds.validator(r"[A-Za-z0-9_\-]+", 1, 80)
_repo = seeds.validator(r"[a-z0-9]+(?:[._\-/][a-z0-9]+)*", 2, 256)
_DENIED = {"AuthorizationError", "AuthorizationErrorException", "AccessDenied", "AccessDeniedException",
           "NotFound", "NotFoundException", "RepositoryNotFoundException", "ResourceNotFoundException"}


LAYER_VERSIONS = (1, 3, 10, 25)  # per --level


class NamedResources(Module):
    name = "aws.named"
    description = "SQS queues, and public SNS topics, ECR repositories and Lambda layers, by name"
    tiers = frozenset({Tier.VISIBLE})

    def run(self, ctx: Context) -> None:
        session = None if anonymous(ctx) else aws(ctx)
        if session:
            region_note(ctx, session)
            ctx.note("SNS, ECR and Lambda layers: private resources cannot be told apart from missing ones")
        else:
            ctx.note("unauthenticated: only SQS queues were checked, not SNS, ECR or Lambda layers")
        mutations = ctx.words("mutations")
        queues = list(dict.fromkeys(seeds.permute(ctx.seeds, mutations, _queue, separators=("-", "_", ""), level=ctx.level)
                                    + [w for w in ctx.words("sqs_queues") if _queue(w)]))
        others = list(dict.fromkeys(seeds.permute(ctx.seeds, mutations, _queue, separators=("-", "_"), level=ctx.level)
                                    + [w for w in mutations if _queue(w)]))
        jobs = [("sqs", r, n) for r in public_regions(ctx, DEEP) for n in queues]
        for kind in ("sns", "ecr", "layer") if session else ():
            jobs += [(kind, r, n) for r in session.regions() for n in others if kind != "ecr" or _repo(n)]
        ctx.debug(f"testing {len(jobs)} resource names")
        ctx.map(lambda job: getattr(self, f"_{job[0]}")(ctx, session, job[1], job[2]), jobs,
                resume_key=lambda job: "/".join(job))

    def _add(self, ctx, service, resource, region, access, evidence, url=""):
        ctx.add(Finding("aws", service, resource, access=access, attribution=Attribution.CONFIRMED,
                        evidence=evidence, region=region, url=url, tier=Tier.VISIBLE))

    def _sqs(self, ctx, session, region, name):
        url = f"https://sqs.{region}.amazonaws.com/{ctx.args.account_id}/{name}"
        response = ctx.http.get(url, params={"Action": "GetQueueAttributes", "Version": "2012-11-05"},
                                key=f"http:sqs:{region}")
        if response is None:
            raise RuntimeError(f"SQS unreachable in {region}")
        arn = f"arn:aws:sqs:{region}:{ctx.args.account_id}:{name}"
        if response.status_code == 200:
            self._add(ctx, "sqs-queue", arn, region, Access.PUBLIC, "anonymous GetQueueAttributes allowed", url)
        elif response.status_code == 403 and "AccessDenied" in response.text:
            self._add(ctx, "sqs-queue", arn, region, Access.PRIVATE, "queue exists, attributes not readable anonymously (send and receive not tested)", url)
        elif "NonExistentQueue" not in response.text:
            raise RuntimeError(f"unexpected SQS answer {response.status_code} in {region}")

    def _probe(self, call):
        """The response if the resource answered us, None if denied or missing."""
        try:
            return call()
        except ClientError as exc:
            if error_code(exc) in _DENIED:
                return None
            raise

    def _sns(self, ctx, session, region, name):
        arn = f"arn:aws:sns:{region}:{ctx.args.account_id}:{name}"
        if self._probe(lambda: session.client("sns", region).get_topic_attributes(TopicArn=arn)):
            self._add(ctx, "sns-topic", arn, region, Access.AUTHENTICATED, "attributes readable from another account")

    def _ecr(self, ctx, session, region, name):
        client = session.client("ecr", region)
        arn = f"arn:aws:ecr:{region}:{ctx.args.account_id}:repository/{name}"
        for call in (client.describe_images, client.list_images):  # a pull-only policy may allow just the second
            if self._probe(lambda: call(registryId=ctx.args.account_id, repositoryName=name, maxResults=1)):
                self._add(ctx, "ecr-repository", arn, region, Access.AUTHENTICATED,
                          "images listable from another account")
                return

    def _layer(self, ctx, session, region, name):
        for version in range(1, LAYER_VERSIONS[ctx.level] + 1):  # early versions are often deleted
            arn = f"arn:aws:lambda:{region}:{ctx.args.account_id}:layer:{name}:{version}"
            if self._probe(lambda: session.client("lambda", region).get_layer_version_by_arn(Arn=arn)):
                self._add(ctx, "lambda-layer", arn, region, Access.AUTHENTICATED,
                          "layer readable from another account")
                return
