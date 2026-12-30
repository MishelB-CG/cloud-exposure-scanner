import argparse
import io
import unittest
from contextlib import redirect_stderr
from unittest import mock

from ces import cli
from ces.core import auth, prompt
from ces.providers.aws.common import DEFAULT_REGIONS
from ces.providers.aws.named import NamedResources

from .fakes import context


class Menu(unittest.TestCase):
    def choose(self, *keys):
        pressed = iter(keys)
        return prompt.select("t", ["a", "b"], key=lambda: next(pressed), stream=io.StringIO(), ansi=True)

    def test_enter_takes_the_default_and_arrows_move(self):
        self.assertEqual(self.choose(prompt.ENTER), 0)
        self.assertEqual(self.choose(prompt.DOWN, prompt.ENTER), 1)
        self.assertEqual(self.choose("x", prompt.UP, prompt.ENTER), 1)

    def test_numbered_fallback(self):
        with mock.patch("builtins.input", side_effect=["9", ""]):
            self.assertEqual(prompt.select("t", ["a", "b"], stream=io.StringIO(), ansi=False), 0)


class Authentication(unittest.TestCase):
    def setUp(self):
        self.provider = cli.load_providers()["gcp"]
        self.modules = list(self.provider.modules)
        self.args = argparse.Namespace(login=None, credentials=None, no_prompt=False)

    def run_step(self, session=False, terminal=True, choices=(0,), signed_in=None):
        with mock.patch.object(self.provider, "has_session", lambda args: session), \
                mock.patch.object(self.provider, "login", signed_in or mock.Mock(return_value=None)), \
                mock.patch.object(auth.prompt, "interactive", return_value=terminal), \
                mock.patch.object(auth.prompt, "select", side_effect=list(choices)) as select, \
                mock.patch.object(auth.shutil, "which", return_value="gcloud"), redirect_stderr(io.StringIO()):
            result = auth.authenticate(self.provider, self.args, self.modules)
        return result, select

    def test_an_existing_session_is_used_without_asking(self):
        (_, selected, skipped), select = self.run_step(session=True)
        self.assertEqual((len(selected), skipped, select.call_count), (len(self.modules), [], 0))

    def test_default_answer_is_unauthenticated(self):
        (_, selected, skipped), _ = self.run_step()
        self.assertEqual(skipped, ["gcp.authenticated"])
        self.assertNotIn("gcp.authenticated", [c.name for c in selected])

    def test_choosing_a_method_signs_in(self):
        signed_in = mock.Mock(return_value=None)
        (_, _, skipped), _ = self.run_step(choices=(1, 1), signed_in=signed_in)
        self.assertEqual((self.args.login, skipped, signed_in.call_count), ("device", [], 1))

    def test_no_terminal_means_no_question(self):
        (_, _, skipped), select = self.run_step(terminal=False)
        self.assertEqual((skipped, select.call_count), (["gcp.authenticated"], 0))


class AnonymousAws(unittest.TestCase):
    def test_named_resources_check_only_queues_and_need_no_session(self):
        seen = []

        def handler(request):
            seen.append(request.url.host)
            return __import__("httpx").Response(400, text="AWS.SimpleQueueService.NonExistentQueue")

        ctx = context(handler, words={"mutations": ["dev"], "sqs_queues": []}, seeds=["acme"],
                      account_id="111122223333", region=[], anonymous=True)
        ctx.module = NamedResources.name
        NamedResources().run(ctx)
        self.assertEqual({h.split(".")[1] for h in seen}, set(DEFAULT_REGIONS))
        self.assertTrue(all(h.startswith("sqs.") for h in seen))
        self.assertFalse(ctx.errors)
