import unittest
from unittest import mock

import httpx

from ces.core import webrefs
from ces.providers.aws.website import AwsWebsite
from ces.providers.aws import account_search as search

from .fakes import FakeDns, context

SITE = """<html><a href="/about">a</a><a href="https://other.example/x">x</a>
<script src="https://cdn.vendor.example/w.js"></script>
<img src="https://acme-assets.s3.eu-west-1.amazonaws.com/l.png">
<img src="https://vendorstuff.s3.amazonaws.com/v.png"></html>"""
SCRIPT = r'var a="https:\/\/d1a2b3c4d5e6f7.cloudfront.net\/x"; p="eu-west-1_Ab3dEf9hI"'


class Extraction(unittest.TestCase):
    def test_each_cloud(self):
        found = {}
        webrefs.extract('https://s3.amazonaws.com/b1-x/k acme.blob.core.windows.net gs://acme-data '
                        'https://acme.firebaseio.com https://x.cloudfunctions.net', "p", found)
        self.assertEqual({(c, k, v) for c, k, v in found}, {
            ("aws", "s3-bucket", "b1-x"), ("azure", "storage-account", "acme"), ("gcp", "gcs-bucket", "acme-data"),
            ("gcp", "firebase-database", "https://acme.firebaseio.com"), ("gcp", "cloud-function", "x.cloudfunctions.net")})


class Harvest(unittest.TestCase):
    def run_module(self, ticked=None, interactive=False, approve=()):
        requested = []

        def handler(request):
            requested.append(request.url.host + request.url.path)
            host = request.url.host
            if host == "acme.com" and request.url.path == "/":
                return httpx.Response(200, text=SITE)
            if host == "cdn.vendor.example":
                return httpx.Response(200, text=SCRIPT)
            return httpx.Response(404)

        ctx = context(handler, domain=["acme.com"], approve=list(approve), no_prompt=not interactive)
        ctx.dns = FakeDns()
        with mock.patch.object(webrefs.prompt, "interactive", return_value=interactive), \
                mock.patch.object(webrefs.prompt, "multiselect", return_value=ticked or set()) as ask, \
                mock.patch("sys.stderr"):
            ctx.module = "aws.website"
            AwsWebsite().run(ctx)
        return ctx, requested, ask

    def probed(self, requested, host):
        return any(r.startswith(host) or f"/{host.split('.')[0]}" in r for r in requested)

    def test_only_resources_named_like_the_target_are_requested(self):
        ctx, requested, _ = self.run_module()
        self.assertTrue(self.probed(requested, "acme-assets"))
        self.assertFalse(self.probed(requested, "vendorstuff"))
        self.assertFalse(self.probed(requested, "d1a2b3c4d5e6f7.cloudfront.net"))
        left = {f.resource for f in ctx.store.findings() if f.service == "web-reference"}
        self.assertEqual(left, {"s3-bucket: vendorstuff", "cloudfront: d1a2b3c4d5e6f7.cloudfront.net",
                                "cognito-user-pool: eu-west-1_Ab3dEf9hI"})

    def test_ticked_and_approved_resources_are_checked(self):
        _, requested, ask = self.run_module(interactive=True)
        self.assertEqual(ask.call_args.args[2], set())  # nothing is ticked for the operator
        _, requested, _ = self.run_module(approve=["*.cloudfront.net"])
        self.assertIn("d1a2b3c4d5e6f7.cloudfront.net/", requested)

    def test_other_sites_are_not_crawled(self):
        _, requested, _ = self.run_module()
        self.assertIn("acme.com/about", requested)
        self.assertFalse(any(r.startswith("other.example") for r in requested))


class AccountSearch(unittest.TestCase):
    def test_finds_each_digit(self):
        self.assertEqual(search.search(lambda prefix: "112233445566".startswith(prefix)), "112233445566")

    def test_needs_access(self):
        with self.assertRaises(ValueError):
            search.search(lambda prefix: False)

    def test_path_forms(self):
        for path in ("s3://my-bucket/a/b.txt", "my-bucket/a/b.txt", "arn:aws:s3:::my-bucket/a/b.txt",
                     "https://my-bucket.s3.eu-west-1.amazonaws.com/a/b.txt",
                     "https://s3.amazonaws.com/my-bucket/a/b.txt"):
            self.assertEqual(search.parse(path), ("my-bucket", "a/b.txt"), path)
        self.assertEqual(search.parse("s3://my-bucket"), ("my-bucket", ""))


class Names(unittest.TestCase):
    def test_people_formats(self):
        from ces.core import people

        self.assertEqual(people.formats("Dana Levi")[:3], ["dana.levi", "dlevi", "danalevi"])

    def test_dkim_target_names_the_tenant(self):
        from ces.providers.azure.tenant import DKIM_TARGET

        for target in ("selector1-acme-com._domainkey.acmeinc.onmicrosoft.com.",
                       "selector1-acme-com._domainkey.acmeinc.r-v1.dkim.mail.microsoft."):
            self.assertEqual(DKIM_TARGET.search(target).group(1), "acmeinc")


class SignedBuckets(unittest.TestCase):
    def test_upgrades_open_buckets_and_leaves_strangers_alone(self):
        from ces.core.models import Access, Finding
        from ces.providers.aws import signed

        listed = []

        class Client:
            def list_objects_v2(self, **kwargs):
                listed.append(kwargs["Bucket"])
                if kwargs.get("ExpectedBucketOwner") == signed.DECOY_OWNER:
                    from botocore.exceptions import ClientError
                    raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListObjectsV2")

            def list_buckets(self):
                return {"Buckets": []}

        ctx = context(account_id="111122223333")
        for name in ("acme-data", "backup"):
            ctx.store.add(Finding("aws", "s3-bucket", name, access=Access.PRIVATE))
        with mock.patch.object(signed, "aws") as session:
            session.return_value.client.return_value = Client()
            ctx.module = signed.SignedS3.name
            signed.SignedS3().run(ctx)
        found = {f.resource: (f.access, f.attribution) for f in ctx.store.findings()}
        self.assertEqual(found["acme-data"], ("authenticated", "confirmed"))
        self.assertEqual(found["backup"], ("private", "unverified"))
        self.assertNotIn("backup", listed)


class AccountSearchRoles(unittest.TestCase):
    def test_a_role_that_cannot_be_assumed_explains_what_is_needed(self):
        from botocore.exceptions import ClientError

        session = mock.Mock()
        session.client.return_value.assume_role.side_effect = ClientError({"Error": {"Code": "AccessDenied"}},
                                                                          "AssumeRole")
        with self.assertRaisesRegex(ValueError, "--role-arn"):
            search.find_account(session, "arn:aws:iam::111122223333:role/r", "b", "k", "us-east-1",
                                sleep=lambda _: None)


class BorrowedRoles(unittest.TestCase):
    def test_waiting_for_iam_is_bounded(self):
        from botocore.exceptions import ClientError

        session = mock.Mock()
        session.client.return_value.assume_role.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "x")
        ticks = iter(range(0, 10_000, 30))
        with self.assertRaises(search.CannotAssume):
            search.find_account(session, "arn:aws:iam::111122223333:role/app", "b-1", "", "us-east-1",
                                sleep=lambda _: None, just_changed=True, clock=lambda: next(ticks))
        self.assertLess(session.client.return_value.assume_role.call_count, 20)

    def test_changes_are_undone_even_when_the_search_fails(self):
        import json
        import tempfile

        calls = []
        trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                         "Action": "sts:AssumeRole"}]}
        session = mock.Mock()
        client = session.client.return_value
        client.get_caller_identity.return_value = {"Account": "111122223333",
                                                   "Arn": "arn:aws:iam::111122223333:user/me"}
        client.list_role_policies.return_value = {"PolicyNames": []}
        client.get_role.return_value = {"Role": {"AssumeRolePolicyDocument": trust}}
        client.update_assume_role_policy.side_effect = lambda **k: calls.append(json.loads(k["PolicyDocument"]))
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(KeyboardInterrupt):
            with search.BorrowedRole(session, "arn:aws:iam::111122223333:role/app", "b-1", True, folder):
                raise KeyboardInterrupt
        self.assertEqual(calls[-1], trust)
        self.assertEqual(calls[0]["Statement"][-1]["Principal"], {"AWS": "arn:aws:iam::111122223333:user/me"})
        client.delete_role_policy.assert_called_once_with(RoleName="app", PolicyName=search.ADDED)

    def test_roles_of_other_accounts_are_refused(self):
        session = mock.Mock()
        session.client.return_value.get_caller_identity.return_value = {"Account": "111122223333", "Arn": "x"}
        with self.assertRaises(ValueError):
            search.BorrowedRole(session, "arn:aws:iam::999999999999:role/app", "b-1", False)
