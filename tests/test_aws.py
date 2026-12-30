import unittest
from unittest import mock

import httpx
from botocore.exceptions import ClientError

from ces.core.context import ModuleAbort
from ces.core.models import Access, Attribution
from ces.providers.aws import iam, s3
from ces.providers.aws.named import NamedResources

from .fakes import context

ACCOUNT = "123456789012"


class S3(unittest.TestCase):
    def check(self, name, handler):
        ctx = context(handler, account_id=ACCOUNT)
        s3.S3Buckets().check(ctx, name)
        return ctx.store.findings()

    def bucket(self, listable=True, owner=ACCOUNT, enforce=True):
        def handler(request):
            if request.method == "HEAD":
                return httpx.Response(200 if listable else 403, headers={"x-amz-bucket-region": "eu-west-1"})
            expected = request.headers.get("x-amz-expected-bucket-owner")
            if not listable or (enforce and expected and expected != owner):
                return httpx.Response(403)
            return httpx.Response(200)
        return handler

    def test_missing_bucket(self):
        self.assertEqual(self.check("acme", lambda r: httpx.Response(404)), [])

    def test_head_hit_without_a_bucket_is_not_reported(self):
        def handler(request):
            return httpx.Response(403 if request.method == "HEAD" else 404)
        self.assertEqual(self.check(f"x-{ACCOUNT}-us-east-1-an", handler), [])

    def test_listable_bucket_owned_by_target(self):
        (finding,) = self.check("acme", self.bucket())
        self.assertEqual((finding.access, finding.attribution), (Access.PUBLIC, Attribution.CONFIRMED))

    def test_listable_bucket_owned_by_someone_else(self):
        (finding,) = self.check("acme", self.bucket(owner="999999999999"))
        self.assertEqual(finding.attribution, Attribution.MISMATCH)

    def test_ignored_owner_header_confirms_nothing(self):
        (finding,) = self.check("acme", self.bucket(enforce=False))
        self.assertEqual(finding.attribution, Attribution.UNVERIFIED)

    def test_private_bucket_named_with_account_is_only_probable(self):
        (finding,) = self.check(f"logs-{ACCOUNT}", self.bucket(listable=False))
        self.assertEqual((finding.access, finding.attribution), (Access.PRIVATE, Attribution.PROBABLE))

    def test_candidates_include_account_derived_names(self):
        ctx = context(account_id=ACCOUNT, words={"s3_account_templates": ["cdk-assets-[ACCOUNT]-[REGION]"],
                                                 "mutations": ["dev"]})
        names = s3.candidates(ctx, ["us-east-1"])
        for expected in (f"cdk-assets-{ACCOUNT}-us-east-1", f"dev-{ACCOUNT}-us-east-1-an", "acme-dev"):
            self.assertIn(expected, names)


class Sqs(unittest.TestCase):
    def run_queue(self, response):
        ctx = context(lambda r: response, account_id=ACCOUNT)
        NamedResources()._sqs(ctx, None, "us-east-1", "jobs")
        return ctx.store.findings()

    def test_public_private_missing(self):
        self.assertEqual(self.run_queue(httpx.Response(200))[0].access, Access.PUBLIC)
        self.assertEqual(self.run_queue(httpx.Response(403, text="<Code>AccessDenied</Code>"))[0].access, Access.PRIVATE)
        self.assertEqual(self.run_queue(httpx.Response(400, text="AWS.SimpleQueueService.NonExistentQueue")), [])

    def test_unknown_answer_is_an_error_not_absence(self):
        with self.assertRaises(RuntimeError):
            self.run_queue(httpx.Response(400, text="SomethingElse"))


class Iam(unittest.TestCase):
    def prober(self, existing):
        class Fake:
            closed = False

            def __init__(self, ctx):
                pass

            def exists(self, arn):
                return arn.split(":", 5)[5] in existing

            def close(self):
                Fake.closed = True

        return Fake

    def test_reports_existing_principals_and_cleans_up(self):
        fake = self.prober({"root", "role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"})
        ctx = context(account_id=ACCOUNT,
                      words={"iam_service_linked": ["aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"],
                             "iam_principals": ["role/nope"]})
        with mock.patch.object(iam, "Prober", fake):
            iam.IamPrincipals().run(ctx)
        (finding,) = ctx.store.findings()
        self.assertEqual(finding.details["aws_service"], "ecs.amazonaws.com")
        self.assertTrue(fake.closed)

    def test_skips_special_principals_that_every_account_accepts(self):
        ctx = context(account_id=ACCOUNT, words={"iam_principals": ["role/aws:ec2-instance", "role/real-one"]})
        names = [path for _, path in iam.candidates(ctx)]
        self.assertIn("real-one", names)
        self.assertNotIn("aws:ec2-instance", names)

    def test_aborts_when_the_positive_control_fails(self):
        with mock.patch.object(iam, "Prober", self.prober(set())):
            with self.assertRaises(ModuleAbort):
                iam.IamPrincipals().run(context(account_id=ACCOUNT))

    def test_rejection_means_absent_other_errors_propagate(self):
        probe = object.__new__(iam.Prober)
        probe.url, probe.arn, probe.sqs = "u", "a", mock.Mock()
        probe.sqs.set_queue_attributes.side_effect = ClientError(
            {"Error": {"Code": "InvalidAttributeValue", "Message": "Invalid value for the parameter Policy."}}, "x")
        self.assertFalse(probe.exists("arn"))
        probe.sqs.set_queue_attributes.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "x")
        with self.assertRaises(ClientError):
            probe.exists("arn")


if __name__ == "__main__":
    unittest.main()
