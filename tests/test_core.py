import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ces import report, seeds
from ces.core import modes, net, scope
from ces.core.context import ModuleAbort
from ces.core.models import Access, Attribution, Finding, Tier
from ces.core.net import Dns, RateLimiter
from ces.core.store import Store

from .fakes import context


class Modes(unittest.TestCase):
    def test_default_runs_every_tier(self):
        self.assertEqual(modes.resolve(None), frozenset(Tier))

    def test_modes_combine(self):
        self.assertEqual(modes.resolve(["quiet", "intrusive"]), {Tier.QUIET, Tier.INTRUSIVE})
        self.assertEqual(modes.resolve(["quiet,visible"]), modes.resolve(["standard"]))

    def test_unknown_mode(self):
        with self.assertRaises(ValueError):
            modes.resolve(["loud"])


class DnsServers(unittest.TestCase):
    def dns(self, servers, alive):
        resolver = Dns(RateLimiter(1000))
        resolver.resolver.nameservers = servers
        with mock.patch.object(net, "answers", lambda server, timeout: server in alive):
            return resolver.drop_silent_servers(), resolver.resolver.nameservers

    def test_silent_servers_are_dropped_in_order(self):
        dropped, kept = self.dns(["10.0.0.1", "10.0.0.2", "10.0.0.3"], {"10.0.0.3", "10.0.0.2"})
        self.assertEqual((dropped, kept), (["10.0.0.1"], ["10.0.0.2", "10.0.0.3"]))

    def test_nothing_dropped_if_none_reply(self):
        dropped, kept = self.dns(["10.0.0.1", "10.0.0.2"], set())
        self.assertEqual((dropped, kept), ([], ["10.0.0.1", "10.0.0.2"]))


class Limits(unittest.TestCase):
    def test_documented_ceilings_cap_the_rate(self):
        fast = RateLimiter(100)
        self.assertEqual(fast.rate_for("aws:rds:eu-west-1"), 12)
        self.assertEqual(fast.rate_for("aws:ec2-snapshots:us-east-1"), 10)
        self.assertEqual(fast.rate_for("aws:ec2:us-east-1"), 20)
        self.assertEqual(fast.rate_for("http:s3"), 100)

    def test_rate_can_go_lower(self):
        self.assertEqual(RateLimiter(2).rate_for("aws:rds:eu-west-1"), 2)


class Levels(unittest.TestCase):
    def test_each_level_tries_at_least_as_many_names(self):
        counts = [len(seeds.permute(["acme"], ["logs", "billing"], seeds.s3_bucket, level=level))
                  for level in (seeds.QUICK, seeds.NORMAL, seeds.DEEP, seeds.MAX)]
        self.assertEqual(counts[0], counts[1])
        self.assertLess(counts[1], counts[2])
        self.assertLess(counts[2], counts[3])

    def test_deep_adds_numbers_years_and_environments(self):
        names = seeds.permute(["acme"], ["billing"], seeds.s3_bucket, level=seeds.DEEP)
        self.assertTrue({"acme-2025", "acme01", "acme-prod-logs"} <= set(names))
        self.assertIn("acme-prod-billing", seeds.permute(["acme"], ["billing"], seeds.s3_bucket, level=seeds.MAX))


class DnsRate(unittest.TestCase):
    def test_has_its_own_rate(self):
        self.assertEqual(context().limiter.rates.get("dns", 200), 200)

    def test_timeouts_are_retried_and_slow_it_down(self):
        limiter = RateLimiter(10_000)
        limiter.rates["dns"] = 10_000
        resolver = Dns(limiter)
        with mock.patch.object(resolver.resolver, "resolve", side_effect=net.dns.exception.Timeout) as resolve:
            for _ in range(5):
                with self.assertRaises(net.dns.exception.Timeout):
                    resolver.lookup("x.example")
        self.assertEqual(resolve.call_count, 10)
        self.assertEqual(limiter.rates["dns"], 5_000)


class Seeds(unittest.TestCase):
    def test_whole_domains_are_bucket_names(self):
        self.assertEqual(seeds.domain_names(["www.acme.com"]), ["www.acme.com", "acme.com", "acme-com", "acmecom"])

    def test_keywords_from_names_and_domains(self):
        self.assertEqual(seeds.keywords(["Acme Corp"], ["www.acme-corp.co.uk"]), ["acme-corp", "acmecorp"])

    def test_permute_validates_and_dedupes(self):
        out = seeds.permute(["acme"], ["dev", "Dev", "x" * 70], seeds.s3_bucket)
        self.assertIn("acme-dev", out)
        self.assertIn("dev.acme", out)
        self.assertEqual(len(out), len(set(out)))
        self.assertTrue(all(3 <= len(n) <= 63 for n in out))


class Run(unittest.TestCase):
    def test_map_counts_errors_and_retries_them_on_resume(self):
        ctx = context()
        ctx.module = "m"

        def work(item):
            if item == "bad":
                raise RuntimeError("boom")

        ctx.map(work, ["good", "bad"])
        self.assertEqual(sum(ctx.errors.values()), 1)
        self.assertTrue(ctx.store.is_done("m", "good"))
        self.assertFalse(ctx.store.is_done("m", "bad"))

    def test_map_propagates_abort(self):
        ctx = context()

        def work(item):
            raise ModuleAbort("stop")

        with self.assertRaises(ModuleAbort):
            ctx.map(work, ["a"])

    def test_store_keeps_state_only_when_resuming(self):
        path = str(Path(tempfile.mkdtemp()) / "state.db")
        store = Store(path)
        store.add(Finding("aws", "s3-bucket", "b"))
        store.close()
        self.assertEqual(len(Store(path, resume=True).findings()), 1)
        self.assertEqual(len(Store(path).findings()), 0)


class Reports(unittest.TestCase):
    def test_escapes_content_and_drops_mismatches(self):
        findings = [
            Finding("aws", "ebs-snapshot", "snap-1", access=Access.PUBLIC, evidence="=HYPERLINK(1)<script>x</script>",
                    url="javascript:alert(1)"),
            Finding("aws", "s3-bucket", "someone-elses", attribution=Attribution.MISMATCH),
        ]
        paths = report.write(Path(tempfile.mkdtemp()), findings, {"provider": "aws", "notes": [], "errors": []})
        page = paths["html"].read_text(encoding="utf-8")
        self.assertNotIn("<script>x</script>", page)
        self.assertNotIn('href="javascript:', page)
        self.assertNotIn("someone-elses", page)
        self.assertEqual(len(json.loads(paths["json"].read_text(encoding="utf-8"))["findings"]), 1)
        self.assertIn("'=HYPERLINK", paths["csv"].read_text(encoding="utf-8"))


class Scope(unittest.TestCase):
    def test_refuses_targets_not_listed(self):
        path = Path(tempfile.mkdtemp()) / "scope.yaml"
        path.write_text('targets: ["123456789012"]\n', encoding="utf-8")
        scope.check(str(path), {"account_id": "123456789012", "domains": []})
        with self.assertRaises(ValueError):
            scope.check(str(path), {"account_id": "999999999999"})


if __name__ == "__main__":
    unittest.main()
