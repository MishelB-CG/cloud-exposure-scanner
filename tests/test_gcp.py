"""GCP provider tests. Everything external is faked: no network, no credentials, no wordlist downloads."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import tempfile
import unittest

import httpx

from ces.cli import build_parser
from ces.core import modes, runner
from ces.core.context import Context
from ces.core.models import Attribution
from ces.core.store import Store
from ces.providers.gcp import PROVIDER, projects
from ces.providers.gcp.authenticated import Authenticated
from ces.providers.gcp.common import Gcp, bucket_name
from ces.providers.gcp.firebase import Firebase as FirebaseModule

from .fakes import context as fake_context

KEY = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
NUMBER = "123456789012"
GCS = "https://storage.googleapis.com/storage/v1/b/"


class Response:
    def __init__(self, status=200, data=None, text=None, headers=None):
        self.status_code = status
        self.data = data
        self.text = text if text is not None else (json.dumps(data) if data is not None else "")
        self.headers = headers or {}

    def json(self):
        return json.loads(self.text)


class FakeHttp:
    """routes: {url: Response | callable(method, kwargs)}. Anything else is 404."""

    def __init__(self, routes=None, default=None):
        self.routes = routes or {}
        self.default = default or Response(404, text="Site Not Found")
        self.calls = []

    def request(self, method, url, key="http", **kwargs):
        self.calls.append((method, url, kwargs))
        answer = self.routes.get(url, self.default)
        return answer(method, kwargs) if callable(answer) else answer

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def urls(self):
        return [url for _, url, _ in self.calls]


class Words:
    def load(self, *names, extra=True):
        return ["getData"] if "gcp_function_names" in names else ["backup"]


def context(argv, routes=None, keywords=(), mode=None, default=None):
    args = build_parser({"gcp": PROVIDER}).parse_args(["gcp"] + argv)
    PROVIDER.targets(args)
    seeds = list(keywords) + list(PROVIDER.seeds(args))
    return Context(args, modes.resolve(mode), Store(), Words(), seeds, workers=4,
                   http=FakeHttp(routes, default), dns=None)


def run(ctx, *names):
    selected = runner.select(PROVIDER, ctx.tiers, list(names), [])
    with contextlib.redirect_stderr(io.StringIO()):
        runner.run(ctx, selected)
    return {(f.service, f.resource): f for f in ctx.store.findings()}


def seed_file(test, text):
    handle, path = tempfile.mkstemp(suffix=".js")
    with os.fdopen(handle, "w") as out:
        out.write(text)
    test.addCleanup(os.remove, path)
    return path


class Arguments(unittest.TestCase):
    def test_needs_more_than_an_org_id(self):
        with self.assertRaises(ValueError):
            context(["--org-id", "1234"])

    def test_rejects_bad_project(self):
        with self.assertRaises(ValueError):
            context(["--project", "a/../b"])

    def test_bucket_names(self):
        self.assertTrue(bucket_name("acme-prod.appspot.com"))
        self.assertFalse(bucket_name("a" * 64))
        self.assertFalse(bucket_name("a..b"))


class Harvest(unittest.TestCase):
    def test_app_config(self):
        known = Gcp()
        known.harvest(f'''firebase.initializeApp({{apiKey:"{KEY}",projectId:"acme-prod",
            storageBucket:"acme-prod.appspot.com",messagingSenderId:"{NUMBER}",
            databaseURL:"https://acme-prod-default-rtdb.firebaseio.com"}});
            fetch("gs://acme-assets/x")''', "probable", "seed")
        self.assertEqual(list(known.projects), ["acme-prod"])
        self.assertEqual(known.number_of["acme-prod"], NUMBER)
        self.assertIn(KEY, known.keys)
        self.assertEqual(set(known.buckets), {"acme-prod.appspot.com", "acme-assets"})
        self.assertIn("https://acme-prod-default-rtdb.firebaseio.com", known.databases)

    def test_service_account_and_android(self):
        known = Gcp()
        known.harvest(f'deploy@acme-ci.iam.gserviceaccount.com <string name="gcm_defaultSenderId">{NUMBER}</string>',
                      "probable", "seed")
        self.assertIn("acme-ci", known.projects)
        self.assertIn(NUMBER, known.numbers)


class Existence(unittest.TestCase):
    def run_check(self, certificate=404, firestore=(403, "Permission denied on the service."), bucket=404):
        def handler(request):
            host = request.url.host
            if host == "www.googleapis.com":
                return httpx.Response(certificate)
            if host == "firestore.googleapis.com":
                return httpx.Response(firestore[0], text=firestore[1])
            if host == "storage.googleapis.com":
                return httpx.Response(bucket)
            return httpx.Response(404)

        ctx = fake_context(handler, project=[], project_number=[], seed_file=[], domain=[], org_id=None, scope=None)
        projects.Projects().check(ctx, "acme-prod", (Attribution.UNVERIFIED, "keyword guess"))
        return ctx.store.findings()

    def test_no_signal_reports_nothing(self):
        self.assertEqual(self.run_check(), [])

    def test_each_signal_proves_existence_but_not_ownership(self):
        for answer in ({"certificate": 200}, {"bucket": 403},
                       {"firestore": (404, "The database (default) does not exist for project acme-prod")},
                       {"firestore": (400, "not available for Firestore in Datastore Mode database")}):
            (finding,) = self.run_check(**answer)
            self.assertEqual((finding.service, finding.attribution), ("gcp-project", Attribution.UNVERIFIED), answer)

    def test_signals_accumulate_in_one_finding(self):
        (finding,) = self.run_check(certificate=200, bucket=403)
        self.assertIn("certificate", finding.evidence)
        self.assertIn("acme-prod_cloudbuild", finding.evidence)

    def test_a_failing_probe_is_an_error_but_keeps_the_other_signals(self):
        with self.assertRaises(RuntimeError):
            self.run_check(certificate=200, bucket=418)


class Firestore(unittest.TestCase):
    def test_answer_for_an_unused_project_is_not_an_error(self):
        ctx = fake_context(lambda r: httpx.Response(403, text="Permission denied on the service."),
                           project=[], project_number=[], seed_file=[], domain=[], scope=None)
        FirebaseModule()._firestore(ctx, "acme-prod", "probe", Attribution.UNVERIFIED, "guess")
        self.assertEqual(ctx.store.findings(), [])


class Projects(unittest.TestCase):
    def test_domain_config_is_probable_and_guess_is_unverified(self):
        config = {"projectId": "acme-prod", "messagingSenderId": NUMBER, "apiKey": KEY}
        other = {"projectId": "acme-dev", "messagingSenderId": "999999999", "apiKey": "AIza" + "b" * 35}
        ctx = context(["-d", "acme.com"], {
            "https://acme.com/__/firebase/init.json": Response(data=config),
            "https://acme-dev.web.app/__/firebase/init.json": Response(data=other),
        }, keywords=["acme"])
        found = run(ctx, "projects")
        self.assertEqual(found[("gcp-project", "acme-prod")].attribution, "probable")
        self.assertEqual(found[("gcp-project", "acme-prod")].details["project_number"], NUMBER)
        self.assertEqual(found[("gcp-project", "acme-dev")].attribution, "unverified")
        self.assertEqual(list(ctx.state["gcp"].keys), [KEY])  # a guessed project's key is not collected


class Storage(unittest.TestCase):
    def routes(self, name, status, permissions=(), owner=""):
        meta = {"projectNumber": owner} if owner else {}
        return {GCS + name: Response(status, meta),
                GCS + name + "/iam/testPermissions": Response(200, {"permissions": list(permissions)})}

    def test_access_and_attribution(self):
        routes = self.routes("acme-prod.appspot.com", 401)
        routes.update(self.routes("acme-prod_cloudbuild", 200, ["storage.objects.list"], "555"))
        routes.update(self.routes("acme-backup", 403, ["storage.objects.get"]))
        ctx = context(["-p", "acme-prod", "--project-number", NUMBER], routes, keywords=["acme"])
        found = run(ctx, "storage")
        default = found[("gcs-bucket", "acme-prod.appspot.com")]
        self.assertEqual((default.access, default.attribution), ("private", "confirmed"))
        squattable = found[("gcs-bucket", "acme-prod_cloudbuild")]
        self.assertEqual((squattable.access, squattable.attribution), ("public", "probable"))
        guess = found[("gcs-bucket", "acme-backup")]
        self.assertEqual((guess.access, guess.attribution), ("public", "unverified"))
        self.assertFalse([u for u in ctx.http.urls() if "/o" in u.removeprefix(GCS)])  # no object access

    def test_owner_number_decides(self):
        routes = self.routes("acme-backup", 200, owner=NUMBER)
        found = run(context(["--project-number", NUMBER], routes, keywords=["acme"]), "storage")
        self.assertEqual(found[("gcs-bucket", "acme-backup")].attribution, "confirmed")

    def test_other_owner_is_mismatch(self):
        config = f'projectId:"acme-prod", messagingSenderId:"{NUMBER}"'
        routes = self.routes("acme-prod_cloudbuild", 200, owner="555555555")
        ctx = context(["--seed-file", seed_file(self, config)], routes)
        found = run(ctx, "storage")
        self.assertEqual(found[("gcs-bucket", "acme-prod_cloudbuild")].attribution, "mismatch")

    def test_failures_are_not_absence(self):
        ctx = context(["-p", "acme-prod"], default=Response(429))
        self.assertEqual(run(ctx, "storage"), {})
        self.assertTrue(ctx.errors)


class Firebase(unittest.TestCase):
    def test_open_and_closed_services(self):
        database = "https://acme-prod-default-rtdb.firebaseio.com/.json"
        documents = "https://firestore.googleapis.com/v1/projects/acme-prod/databases/(default)/documents/"

        class Routes(dict):
            def get(self, url, default=None):
                if url.startswith(documents):
                    return Response(403, text="Missing or insufficient permissions.")
                return super().get(url, default)

        ctx = context(["-p", "acme-prod"])
        ctx.http.routes = Routes({
            database: Response(200, {"secret_table": True}),
            "https://firebasestorage.googleapis.com/v0/b/acme-prod.appspot.com/o": Response(200, {"items": []}),
        })
        found = run(ctx, "firebase")
        opened = found[("firebase-database", database.removesuffix("/.json"))]
        self.assertEqual((opened.access, opened.attribution), ("public", "confirmed"))
        self.assertNotIn("secret_table", json.dumps(opened.to_dict()))
        self.assertEqual(found[("firestore", "projects/acme-prod/databases/(default)")].access, "private")
        self.assertEqual(found[("firebase-storage", "acme-prod.appspot.com")].access, "public")
        listing = [k["params"] for _, u, k in ctx.http.calls if u.startswith("https://firebasestorage")]
        self.assertTrue(all(p["prefix"].startswith("ces-probe-") for p in listing))


class Invocation(unittest.TestCase):
    def test_guessed_projects_are_never_invoked(self):
        ctx = context([] + ["-k", "acme"], keywords=["acme"])
        run(ctx, "functions", "web")
        self.assertFalse([u for u in ctx.http.urls() if "cloudfunctions.net" in u or "run.app" in u])

    def test_function_and_cloud_run(self):
        ctx = context(["-p", "acme-prod", "--project-number", NUMBER, "--region", "us-central1"], {
            "https://us-central1-acme-prod.cloudfunctions.net/getData": Response(403),
            f"https://api-{NUMBER}.us-central1.run.app/": Response(200),
        }, mode=["intrusive"])
        found = run(ctx, "functions", "web")
        self.assertEqual(found[("cloud-function", "acme-prod/getData")].access, "private")
        self.assertEqual(found[("cloud-run", f"api-{NUMBER}.us-central1.run.app")].access, "public")
        self.assertFalse([u for u in ctx.http.urls() if "appspot.com" in u])  # visible tier excluded

    def test_standard_mode_skips_intrusive(self):
        names = [c.name for c in runner.select(PROVIDER, modes.resolve(["standard"]), [], [])]
        self.assertEqual(names, ["gcp.website", "gcp.projects", "gcp.serviceaccounts", "gcp.storage", "gcp.firebase", "gcp.web", "gcp.registry"])


class Registry(unittest.TestCase):
    def test_anonymous_token_flow(self):
        url = "https://gcr.io/v2/acme-prod/tags/list"

        def tags(method, kwargs):
            if "headers" not in kwargs:
                return Response(401)
            return Response(200, {"child": ["api"], "tags": []})

        ctx = context(["-p", "acme-prod", "--region", "us-central1"],
                      {url: tags, "https://gcr.io/v2/token": Response(200, {"token": "anon"})})
        found = run(ctx, "registry")
        self.assertEqual(found[("container-registry", "gcr.io/acme-prod")].details["children"], ["api"])
        self.assertFalse([u for u in ctx.http.urls() if "/manifests/" in u or "/blobs/" in u])


class ApiKeys(unittest.TestCase):
    def test_key_maps_number_and_stays_masked(self):
        answer = {"projectId": NUMBER, "authorizedDomains": ["acme-prod.firebaseapp.com", "acme.com"]}
        ctx = context(["--seed-file", seed_file(self, f'key="{KEY}"'), "-d", "acme.com"], {
            "https://www.googleapis.com/identitytoolkit/v3/relyingparty/getProjectConfig": Response(200, answer),
        })
        found = run(ctx, "apikeys")
        self.assertEqual(found[("gcp-project", "acme-prod")].details["project_number"], NUMBER)
        self.assertNotIn(KEY, json.dumps([f.to_dict() for f in found.values()]))
        self.assertNotIn(KEY, str(ctx.store.db.execute("SELECT * FROM done").fetchall()))


class AuthenticatedPass(unittest.TestCase):
    def setUp(self):
        original = Authenticated.__dict__["headers_factory"]
        self.addCleanup(setattr, Authenticated, "headers_factory", original)

    def test_skips_without_credentials(self):
        def missing(*_):
            raise OSError("none")

        Authenticated.headers_factory = staticmethod(missing)
        ctx = context(["-p", "acme-prod"])
        run(ctx, "authenticated")
        self.assertFalse(ctx.http.calls)
        self.assertTrue(any("credentials" in note for note in ctx.notes))

    def test_upgrades_private_bucket(self):
        Authenticated.headers_factory = staticmethod(lambda *_: {"Authorization": "Bearer t"})
        bucket = "acme-prod.appspot.com"

        def test_permissions(method, kwargs):
            return Response(200, {"permissions": ["storage.objects.list"]} if "headers" in kwargs else {})

        ctx = context(["-p", "acme-prod"], {
            GCS + bucket: Response(401),
            GCS + bucket + "/iam/testPermissions": test_permissions,
            "https://bigquery.googleapis.com/bigquery/v2/projects/acme-prod/datasets":
                Response(200, {"datasets": [{"datasetReference": {"datasetId": "sales"}}]}),
            "https://compute.googleapis.com/compute/v1/projects/acme-prod/global/images":
                Response(403, text="SERVICE_DISABLED"),
        })
        found = run(ctx, "storage", "authenticated")
        self.assertEqual(found[("gcs-bucket", bucket)].access, "authenticated")
        self.assertEqual(found[("bigquery-dataset", "acme-prod:sales")].access, "authenticated")
        self.assertTrue(any("compute" in message for _, message in ctx.errors))


if __name__ == "__main__":
    unittest.main()
