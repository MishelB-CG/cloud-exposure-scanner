"""Azure provider against fake HTTP and DNS: nothing leaves the machine."""
import re
import unittest
from unittest import mock

import httpx

from ces import cli
from ces.providers.azure import users as users_module
from ces.core import modes, runner
from ces.core.context import Context
from ces.core.models import Access, Attribution
from ces.core.store import Store
from ces.providers.azure import PROVIDER, gallery

TENANT = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"
SUB = "33333333-3333-3333-3333-333333333333"
LOGIN = "login.microsoftonline.com"


class Words:
    lists = {"azure_mutations": ["dev"], "mutations": [], "azure_containers": ["public", "backup"],
             "iam_users_iamfinder": ["alice", "bob"]}

    def load(self, *names, extra=True):
        return list(dict.fromkeys(w for n in names for w in self.lists.get(n, [])))


class FakeHttp:
    def __init__(self, handler):
        self.handler, self.requests = handler, []

    def request(self, method, url, key="http", retries=None, follow_redirects=False, limit=0, **kwargs):
        request = httpx.Request(method, url, **kwargs)
        self.requests.append(request)
        return self.handler(request)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def head(self, url, **kwargs):
        return self.request("HEAD", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)


class FakeDns:
    def __init__(self, names=(), wildcards=()):
        self.names, self.wildcards = set(names), set(wildcards)

    def exists(self, name):
        return name in self.names

    def lookup(self, name, rtype="A"):
        if rtype == "CNAME":
            return []
        return ["192.0.2.1"] if self.exists(name) else None

    def is_wildcard(self, suffix):
        return suffix in self.wildcards


def challenge(tenant):
    return httpx.Response(401, headers={
        "WWW-Authenticate": f"Bearer authorization_uri=https://{LOGIN}/{tenant}/oauth2/authorize resource_id=x"})


def openid(tenant):
    return httpx.Response(200, json={"token_endpoint": f"https://{LOGIN}/{tenant}/oauth2/token"})


NO_TENANT = {"error": "invalid_tenant"}


def make(argv, handler, dns=None, only=()):
    args = cli.build_parser({"azure": PROVIDER}).parse_args(["azure", *argv])
    PROVIDER.targets(args)
    args.subdomains = False  # no certificate logs in these tests
    tiers = modes.resolve(args.mode)
    seeds = cli.seeds.keywords(args.keyword, args.domain) + PROVIDER.seeds(args)
    ctx = Context(args, tiers, Store(), Words(), list(dict.fromkeys(seeds)), rate=100000, workers=4,
                  http=FakeHttp(handler), dns=dns or FakeDns())
    ctx.log = lambda message: None
    return ctx, runner.select(PROVIDER, tiers, list(only), [])


def run(ctx, modules):
    runner.run(ctx, modules)
    return {(f.service, f.resource): f for f in ctx.store.findings()}


def cloud(request):
    """A tenant with domain acme.com, storage 'acme' (public access on) and 'acmedev' (someone else's)."""
    host, path, query = request.url.host, request.url.path, dict(request.url.params)
    if host == "dev.azure.com":
        return httpx.Response(302 if path.startswith("/acme/") else 404)
    if host in ("acme.com", "www.acme.com"):
        return httpx.Response(404)
    if host == LOGIN and path.endswith("openid-configuration"):
        name = path.split("/")[1]
        if name in ("acme.com", "acme.onmicrosoft.com", TENANT):
            return openid(TENANT)
        if name == "acmedev.onmicrosoft.com":
            return openid(OTHER)
        return httpx.Response(400, json=NO_TENANT)
    if path == "/getuserrealm.srf":
        return httpx.Response(200, json={"NameSpaceType": "Managed", "FederationBrandName": "Acme Rockets"})
    if host == "management.azure.com" and path.startswith("/subscriptions/"):
        return httpx.Response(401, headers={
            "WWW-Authenticate": f'Bearer authorization_uri="https://login.windows.net/{TENANT}", error="invalid_token"'})
    if path == "/common/GetCredentialType":
        user = __import__("json").loads(request.content)["username"]
        known = user in ("alice@acme.com", "admin@acme.com")
        return httpx.Response(200, json={"IfExistsResult": 0 if known else 1, "ThrottleStatus": 0})
    if host == "azmap.dev":
        return httpx.Response(200, json={"tenant_id": TENANT, "email_domains": ["acme.com", "acme.io"]})
    if host.endswith(".core.windows.net"):
        if "x-ms-version" in request.headers:
            return challenge(TENANT if host.startswith("acme.") else OTHER)
        if path == "/public":
            return httpx.Response(200, text="<EnumerationResults/>")
        return httpx.Response(404, headers={"x-ms-error-code": "ContainerNotFound"})
    if host.endswith(".vault.azure.net"):
        return challenge(TENANT)
    if host.endswith(".azurewebsites.net"):
        return httpx.Response(302, headers={"location": f"https://{LOGIN}/{TENANT}/oauth2/v2.0/authorize"})
    if host.endswith(".azurecr.io"):
        if path == "/oauth2/token":
            return httpx.Response(200, json={"access_token": "anon"})
        return httpx.Response(200, json={"repositories": ["app"]})
    raise AssertionError(f"unexpected request {request.method} {request.url}")


RESOURCES = FakeDns({"acme.blob.core.windows.net", "acme.file.core.windows.net", "acmedev.blob.core.windows.net",
                     "acme.vault.azure.net", "acme.azurewebsites.net", "acme.scm.azurewebsites.net",
                     "acmedev.azurecr.io", "acme-dev.westeurope.cloudapp.azure.com"})


class Targets(unittest.TestCase):
    def parse(self, *argv):
        return PROVIDER.targets(cli.build_parser({"azure": PROVIDER}).parse_args(["azure", *argv]))

    def test_validation(self):
        with self.assertRaises(ValueError):
            self.parse()
        with self.assertRaises(ValueError):
            self.parse("--tenant-id", "nope")
        self.assertEqual(self.parse("-d", "Acme.com.")["domains"], ["acme.com"])
        self.assertEqual(self.parse("-k", "acme")["keywords"], ["acme"])

    def test_modes(self):
        names = lambda mode: {c.name for c in runner.select(PROVIDER, modes.resolve([mode]), [], [])}
        self.assertEqual(len(names("all")), len(PROVIDER.modules))
        self.assertEqual(names("quiet"), {"azure.tenant", "azure.dns", "azure.gallery"})
        self.assertEqual(names("intrusive"), {"azure.users"})
        self.assertEqual(names("thirdparty"), {"azure.domains-3p"})


class FullRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx, modules = make(["-d", "acme.com", "--subscription-id", SUB], cloud, RESOURCES)
        with mock.patch.object(gallery, "operator_token", return_value=""):
            cls.found = run(cls.ctx, modules)

    def get(self, service, resource):
        return self.found[(service, resource)]

    def test_no_errors(self):
        self.assertEqual(dict(self.ctx.errors), {})
        self.assertFalse([n for n in self.ctx.notes if "failed:" in n])
        self.assertTrue(any("azure.gallery: not checked" in n for n in self.ctx.notes))

    def test_tenant(self):
        self.assertEqual(self.get("tenant", TENANT).attribution, Attribution.CONFIRMED)
        self.assertEqual(self.get("subscription", SUB).details["tenant_id"], TENANT)
        self.assertEqual(self.get("tenant-domain", "acme.onmicrosoft.com").attribution, Attribution.CONFIRMED)
        self.assertEqual(self.get("tenant-domain", "acmedev.onmicrosoft.com").attribution, Attribution.MISMATCH)
        self.assertEqual(self.get("tenant-domain", "acme.io").attribution, Attribution.PROBABLE)
        self.assertIn("acme-rockets", self.ctx.seeds)

    def test_resources(self):
        account = self.get("storage-account", "acme")
        self.assertEqual(account.attribution, Attribution.CONFIRMED)
        self.assertEqual(account.details["endpoints"], ["blob", "file"])
        self.assertEqual(self.get("storage-account", "acmedev").attribution, Attribution.MISMATCH)
        self.assertEqual(self.get("key-vault", "acme.vault.azure.net").attribution, Attribution.CONFIRMED)
        self.assertEqual(self.get("vm-dns-label", "acme-dev.westeurope.cloudapp.azure.com").region, "westeurope")
        self.assertIn(("app-service-scm", "acme.scm.azurewebsites.net"), self.found)

    def test_access(self):
        container = self.get("blob-container", "acme/public")
        self.assertEqual((container.access, container.attribution), (Access.PUBLIC, Attribution.CONFIRMED))
        self.assertNotIn(("blob-container", "acme/backup"), self.found)
        app = self.get("app-service", "acme.azurewebsites.net")
        self.assertEqual((app.access, app.attribution), (Access.PRIVATE, Attribution.PROBABLE))
        self.assertEqual(self.get("container-registry", "acmedev.azurecr.io").access, Access.PUBLIC)

    def test_nothing_past_attribution_on_mismatch(self):
        urls = [str(r.url) for r in self.ctx.http.requests]
        self.assertFalse([u for u in urls if u.startswith("https://acmedev.blob") and "restype" in u])
        self.assertTrue(all("maxresults=1" in u for u in urls if "restype=container" in u))

    def test_users(self):
        users = {r for s, r in self.found if s == "entra-user"}
        self.assertEqual(users, {"alice@acme.com", "admin@acme.com"})


class Failures(unittest.TestCase):
    def test_anonymous_access_disabled_skips_containers(self):
        def handler(request):
            if "x-ms-version" not in request.headers and request.url.host.endswith(".core.windows.net"):
                return httpx.Response(409, headers={"x-ms-error-code": "PublicAccessNotPermitted"})
            return cloud(request)

        ctx, modules = make(["-d", "acme.com", "-m", "standard"], handler, RESOURCES, only=["dns", "blob"])
        run(ctx, modules)
        self.assertEqual(sum("restype" in str(r.url) for r in ctx.http.requests), 2)  # one probe per account
        self.assertEqual(dict(ctx.errors), {})

    def test_unreachable_is_an_error_not_absence(self):
        ctx, modules = make(["-k", "acme"], lambda request: None, only=["tenant"])
        self.assertEqual(run(ctx, modules), {})
        self.assertTrue(ctx.errors)
        self.assertFalse(ctx.store.is_done("azure.tenant", "acme"))

    def test_wildcard_zone_is_not_reported(self):
        dns = FakeDns({"acme.azurewebsites.net"}, {"azurewebsites.net"})
        ctx, modules = make(["-k", "acme"], cloud, dns, only=["dns"])
        self.assertEqual(run(ctx, modules), {})
        self.assertTrue(any("wildcard" in n for n in ctx.notes))

    def users(self, answer):
        def handler(request):
            return answer(request) if request.url.path == "/common/GetCredentialType" else cloud(request)

        ctx, modules = make(["-d", "acme.com"], handler, only=["users"])
        return ctx, run(ctx, modules)

    def test_every_name_exists(self):
        ctx, found = self.users(lambda r: httpx.Response(200, json={"IfExistsResult": 0, "ThrottleStatus": 0}))
        self.assertEqual(found, {})
        self.assertTrue(any("cannot be told apart" in n for n in ctx.notes))

    def setUp(self):
        patcher = mock.patch.object(users_module, "BACKOFF", ())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_throttled_control_is_reported_plainly(self):
        ctx, _ = self.users(lambda r: httpx.Response(200, json={"IfExistsResult": 1, "ThrottleStatus": 1}))
        self.assertTrue(any("throttling your IP" in n for n in ctx.notes), ctx.notes)

    def test_throttled_is_unknown(self):
        def answer(request):
            control = b'"zz' in request.content
            return httpx.Response(200, json={"IfExistsResult": 1 if control else 0,
                                             "ThrottleStatus": 0 if control else 1})

        ctx, found = self.users(answer)
        self.assertEqual(found, {})
        self.assertFalse(ctx.store.is_done("azure.users", "alice@acme.com"))
        self.assertTrue(any("throttl" in n for n in ctx.notes))

    def test_abort_says_how_many_names_were_left(self):
        def answer(request):
            control = b'"zz' in request.content
            return httpx.Response(200, json={"IfExistsResult": 1, "ThrottleStatus": 0 if control else 1})

        ctx, _ = self.users(answer)
        self.assertTrue(any(re.search(r"\d+ of \d+ user names", n) for n in ctx.notes), ctx.notes)


class Galleries(unittest.TestCase):
    def test_publisher_domain_and_keyword(self):
        def row(name, **metadata):
            return {"name": name, "location": "westeurope", "properties": {"communityMetadata": metadata}}

        def handler(request):
            if request.url.host != "management.azure.com":
                return cloud(request)
            self.assertEqual(request.headers["authorization"], "Bearer mine")
            if b"skipToken" not in request.content:
                return httpx.Response(200, json={"data": [row("x-1", publisherContact="ops@acme.com")],
                                                 "$skipToken": "next"})
            return httpx.Response(200, json={"data": [row("acme-2", publisherUri="https://notacme.com"),
                                                      row("zzz-3", publisherUri="notacme.com")]})

        ctx, modules = make(["-d", "acme.com"], handler, only=["gallery"])
        with mock.patch.object(gallery, "operator_token", return_value="mine"):
            found = run(ctx, modules)
        self.assertEqual({r: f.attribution for (_, r), f in found.items()},
                         {"x-1": Attribution.PROBABLE, "acme-2": Attribution.UNVERIFIED})


if __name__ == "__main__":
    unittest.main()
