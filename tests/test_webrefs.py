import json
import unittest
from unittest import mock

import httpx

from ces.core import webrefs
from ces.core.libraries import is_library
from ces.providers.aws.website import AwsWebsite
from ces.providers.aws import cognito
from ces.core.models import Access, Attribution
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


class GcpFromHackTricks(unittest.TestCase):
    KEY = "AIza" + "Sy" + "A1b2C3d4E5" * 3 + "xyz"  # made up, 39 characters

    def test_new_references_keep_their_case(self):
        found = {}
        webrefs.extract(f'k="{self.KEY}" https://api.gateway.dev x.apigee.net https://my-proj-123.uc.r.appspot.com',
                        "https://acme.com/a.js", found)
        kinds = {kind: value for _, kind, value in found}
        self.assertEqual(kinds["api-key"], self.KEY)
        self.assertLessEqual({"api-gateway", "apigee", "firebase-app"}, set(kinds))

    def test_keys_from_the_targets_own_files_need_no_approval(self):
        own = webrefs.Reference("gcp", "api-key", self.KEY, ["https://acme.com/app.js"])
        vendor = webrefs.Reference("gcp", "api-key", self.KEY, ["https://cdn.vendor.example/w.js"])
        self.assertTrue(webrefs.served_by_target(own, ["acme.com"]))
        self.assertFalse(webrefs.served_by_target(vendor, ["acme.com"]))
        self.assertNotIn(self.KEY[8:-4], webrefs.shown("api-key", self.KEY))

    def test_storage_cname_names_the_bucket_after_the_host(self):
        class Dns(FakeDns):
            def lookup(self, name, rtype="A"):
                return ["c.storage.googleapis.com."] if name == "static.acme.com" else []

        ctx = context(domain=["acme.com"])
        ctx.dns, found = Dns(), {}
        webrefs.cnames(ctx, ["acme.com"], found)
        self.assertEqual([(kind, value) for _, kind, value in found], [("gcs-bucket", "static.acme.com")])

class AwsAndAzureFromHackTricks(unittest.TestCase):
    def test_credentials_are_reported_masked_and_only_from_the_targets_files(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        into = {}
        webrefs.extract(f'k="{key}"', "https://www.acme.com/app.js", into)
        webrefs.extract('AccountKey=' + "a" * 86 + "==", "https://vendor.example/x.js", into)
        ctx = context(domain=["acme.com"], no_prompt=True, approve=[])
        ctx.state["webrefs"] = list(into.values())
        AwsWebsite().run(ctx)
        found = [f for f in ctx.store.findings() if f.service == "exposed-credential"]
        self.assertEqual(len(found), 1)
        self.assertNotIn(key, found[0].resource + found[0].evidence)
        self.assertFalse(any(webrefs.served_by_target(r, ["acme.com"]) for r in into.values() if r.cloud == "azure"))

    def test_new_references(self):
        into = {}
        webrefs.extract("https://acme-a1b2.westeurope-01.azurewebsites.net https://acme.vault.azure.net/x "
                        "acme.abc.eu-west-1.rds.amazonaws.com", "s", into)
        self.assertEqual({(cloud, kind) for cloud, kind, _ in into},
                         {("azure", "app-service-host"), ("azure", "key-vault"), ("aws", "database-endpoint")})

    def test_dangling_cnames_are_found_by_dns_alone(self):
        class Dns(FakeDns):
            def lookup(self, name, rtype="A"):
                if rtype == "CNAME":
                    return {"www.acme.com": ["gone.trafficmanager.net."],
                            "cdn.acme.com": ["s3-website-us-east-1.amazonaws.com."]}.get(name)
                return None

        ctx = context()
        ctx.dns, into, dangling = Dns(), {}, []
        webrefs.cnames(ctx, ["acme.com"], into, dangling)
        self.assertEqual(dangling, [("azure", "www.acme.com", "gone.trafficmanager.net")])
        self.assertIn(("aws", "s3-bucket", "cdn.acme.com"), into)

    def test_a_missing_referenced_bucket_is_reported(self):
        into = {}
        webrefs.extract("https://acme-assets.s3.amazonaws.com/a.png", "https://acme.com", into)
        ctx = context(domain=["acme.com"], no_prompt=True, approve=[])
        ctx.state["webrefs"] = list(into.values())
        AwsWebsite().run(ctx)
        self.assertEqual([f.service for f in ctx.store.findings()], ["s3-bucket-missing"])


class CognitoGuest(unittest.TestCase):
    POOL = "eu-west-1:12345678-1234-1234-1234-123456789012"

    def run_probe(self, answer, terminal=True, account="111111111111"):
        calls = []

        class Client:
            def get_id(self, **_):
                calls.append("get_id")
                return {"IdentityId": "eu-west-1:new"}

            def get_credentials_for_identity(self, **_):
                return {"Credentials": {"AccessKeyId": "k", "SecretKey": "very-secret", "SessionToken": "t"}}

            def get_caller_identity(self):
                return {"Account": "111111111111", "Arn": "arn:aws:sts::111111111111:assumed-role/guest/x"}

        ctx = context(domain=["acme.com"], no_prompt=False, approve=["*"], account_id=account)
        into = {}
        webrefs.extract(f'IdentityPoolId:"{self.POOL}"', "https://acme.com/app.js", into)
        ctx.state["webrefs"] = list(into.values())
        with mock.patch.object(cognito.prompt, "interactive", return_value=terminal), \
                mock.patch.object(cognito.prompt, "select", return_value=answer), \
                mock.patch.object(cognito, "client", return_value=Client()):
            AwsWebsite().run(ctx)
        return calls, ctx.store.findings()

    def test_nothing_is_requested_without_a_yes(self):
        for answer, terminal in ((0, True), (1, False)):  # declined; nobody to ask
            calls, found = self.run_probe(answer, terminal)
            self.assertEqual(calls, [])
            self.assertIn("NOT tested", found[0].evidence)

    def test_a_confirmed_probe_reports_the_role_and_keeps_no_credentials(self):
        calls, found = self.run_probe(1)
        self.assertEqual(calls, ["get_id"])
        self.assertEqual((found[0].access, found[0].attribution), (Access.PUBLIC, Attribution.CONFIRMED))
        self.assertNotIn("very-secret", repr(found[0]))
        self.assertEqual(self.run_probe(1, account="222222222222")[1][0].attribution, Attribution.MISMATCH)


class Thoroughness(unittest.TestCase):
    def test_libraries_are_told_from_the_apps_own_code(self):
        for url in ("https://cdnjs.cloudflare.com/x/y.js", "https://unpkg.com/a", "https://acme.com/js/jquery-3.7.1.min.js",
                    "https://www.googletagmanager.com/gtm.js"):
            self.assertTrue(is_library(url, ["acme.com"]), url)
        for url in ("https://acme.com/static/main.3f2a.js", "https://acme.com/vendor.js",
                    "https://d111111abcdef8.cloudfront.net/app.js", "https://cdn.acme.com/bundle.js"):
            self.assertFalse(is_library(url, ["acme.com"]), url)

    def test_the_script_tree_is_followed_without_running_it(self):
        files = {
            "/": '<script type="module" src="/assets/app.js"></script>',
            "/assets/app.js": 'import x from "./lazy.js"; const deps=["assets/vite.js"];'
                              'r.u=e=>"static/js/"+e+"."+{7:"ab12",9:"cd34"}[e]+".chunk.js";',
            "/assets/lazy.js": '//# sourceMappingURL=lazy.js.map',
            "/assets/lazy.js.map": json.dumps({"sources": ["src/config.ts", "node_modules/x/i.js"], "sourcesContent": [
                "const b='s3://acme-from-source-map'", "s3://vendor-bucket"]}),
            "/assets/vite.js": "s3://acme-from-vite",
            "/static/js/9.cd34.chunk.js": "s3://acme-from-chunk",
        }

        def handler(request):
            body = files.get(request.url.path) if request.url.host == "acme.com" else None
            return httpx.Response(404) if body is None else httpx.Response(200, text=body)

        ctx, into = context(handler), {}
        webrefs.crawl(ctx, ["acme.com"], into, ["acme.com"])
        self.assertEqual({value for _, _, value in into},
                         {"acme-from-source-map", "acme-from-vite", "acme-from-chunk"})

    def test_a_hostile_page_cannot_reach_your_own_network(self):
        requested = []

        def handler(request):
            requested.append(request.url.host)
            if request.url.path == "/":
                return httpx.Response(200, text='<script src="http://127.0.0.1/a.js"></script>'
                                                '<script src="http://router.acme.com/b.js"></script>'
                                                '<script src="/go.js"></script>')
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/x.js"})

        class Dns(FakeDns):
            def lookup(self, name, rtype="A"):
                return ["192.168.1.1"] if name == "router.acme.com" else None

        ctx = context(handler)
        ctx.dns = Dns()
        webrefs.crawl(ctx, ["acme.com"], {}, ["acme.com"])
        self.assertEqual(set(requested), {"acme.com"})

    def test_subdomains_from_certificates_and_dns_are_crawled(self):
        def handler(request):
            if request.url.host == "crt.sh":
                return httpx.Response(200, json=[{"name_value": "*.acme.com\nportal2.acme.com\nother.org"}])
            if request.url.host == "found.acme.com":
                return httpx.Response(200, text="https://acme-found.s3.amazonaws.com/x")
            if request.url.host == "portal2.acme.com":
                return httpx.Response(200, text='<script src="https://cdnjs.cloudflare.com/lib.js"></script>')
            self.assertNotEqual(request.url.host, "cdnjs.cloudflare.com")
            return httpx.Response(404)

        ctx = context(handler, words={"subdomains": ["found", "absent"]}, domain=["acme.com"], subdomains=True)
        ctx.dns = FakeDns({"found.acme.com", "portal2.acme.com", "acme.com"})
        refs = webrefs.references(ctx)
        self.assertEqual([r.value for r in refs], ["acme-found"])
        self.assertTrue(any("portal2.acme.com" in n for n in ctx.notes))
        self.assertFalse(any("other.org" in n for n in ctx.notes))

    def test_searching_only_near_the_anchors_loses_nothing(self):
        samples = ("acme.s3.amazonaws.com", "s3://acme-b", "eu-west-1:12345678-1234-1234-1234-123456789012",
                   "eu-west-1_AbCdEf123", "public.ecr.aws/acme", "AKIA" + "A" * 16, "da2-" + "a" * 26,
                   "AccountKey=" + "a" * 86 + "==", "sv=2024-01-01&ss=b&sig=" + "a" * 40, "acme.vault.azure.net",
                   "acme.azconfig.io", "acme.cloudapp.net", "x.trafficmanager.net", "x.hcp.weu.azmk8s.io",
                   "gs://acme-b", 'storageBucket:"acme-b"', 'projectId:"acme-proj"', "https://a.firebaseio.com",
                   "a.web.app", "a.run.app", "a.gateway.dev", "a.apigee.net", "a.endpoints.p.cloud.goog",
                   "AIza" + "b" * 35, '"private_key_id": "' + "a" * 40 + '"', "a.cloudfunctions.net",
                   "d111111abcdef8.cloudfront.net", "a.awsapps.com", "acme.blob.core.windows.net")
        filler = "var x=1;" * 500
        for sample in samples:
            whole, near = {}, {}
            webrefs.extract(sample, "s", whole)
            webrefs.extract(filler + " " + sample + " " + filler, "s", near)
            self.assertTrue(whole, sample)
            self.assertEqual(set(near), set(whole), sample)


if __name__ == "__main__":
    unittest.main()
