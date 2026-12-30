import argparse
import unittest
from unittest import mock

from ces import cli, multicloud

PROVIDERS = cli.load_providers()


def parse(*argv):
    return cli.build_parser(PROVIDERS).parse_args(["mc", *argv])


class MultiCloud(unittest.TestCase):
    def runs(self, *argv):
        args = parse(*argv)
        return {n: multicloud.for_provider(n, args) for n in multicloud.ORDER}

    def test_every_provider_option_is_accepted(self):
        accepted = set()
        for action in cli.build_parser(PROVIDERS)._subparsers._group_actions[0].choices["mc"]._actions:
            accepted.update(action.option_strings)
        for provider in PROVIDERS.values():
            own = argparse.ArgumentParser(add_help=False)
            provider.add_arguments(own)
            for action in own._actions:
                for flag in action.option_strings:
                    if flag != "--region":  # split into --aws-region and --gcp-region
                        self.assertIn(flag, accepted)

    def test_a_provider_without_a_target_is_left_out(self):
        args = parse("--account-id", "123456789012")
        self.assertEqual([n for n in multicloud.ORDER if not multicloud.why_not(n, args)], ["aws"])

    def test_nothing_is_signed_in_unless_ticked(self):
        runs = self.runs("-a", "123456789012", "-k", "acme")
        with mock.patch.object(multicloud.prompt, "interactive", return_value=True), \
                mock.patch.object(multicloud.prompt, "multiselect", return_value=set()) as asked, \
                mock.patch.object(PROVIDERS["azure"], "has_session") as session:
            multicloud.authenticate(PROVIDERS, runs)
        self.assertEqual(asked.call_args.args[2], set())  # nothing ticked to begin with
        session.assert_not_called()
        self.assertTrue(all(a.anonymous for a in runs.values()))

    def test_ticking_aws_lists_profiles_and_uses_the_one_picked(self):
        runs = self.runs("-a", "123456789012", "-k", "acme")
        with mock.patch.object(multicloud.prompt, "interactive", return_value=True), \
                mock.patch.object(multicloud.prompt, "multiselect", return_value={0}), \
                mock.patch.object(multicloud.boto3, "Session") as session, \
                mock.patch.object(multicloud.prompt, "select", return_value=1) as select, \
                mock.patch.object(multicloud, "operator_account", return_value="111111111111"):
            session.return_value.available_profiles = ["default", "work"]
            multicloud.authenticate(PROVIDERS, runs)
        self.assertEqual(select.call_args.args[1][:2], ["default", "work"])
        self.assertEqual((runs["aws"].profile, runs["aws"].anonymous), ("work", False))
        self.assertTrue(runs["azure"].anonymous and runs["gcp"].anonymous)

    def test_unauthenticated_reaches_all_three_and_rejects_named_credentials(self):
        runs = self.runs("-a", "123456789012", "-k", "acme", "--unauthenticated")
        multicloud.authenticate(PROVIDERS, runs)
        self.assertTrue(all(a.anonymous for a in runs.values()))
        with self.assertRaises(ValueError):
            multicloud.authenticate(PROVIDERS, self.runs("-a", "123456789012", "--profile", "p", "--unauthenticated"))


if __name__ == "__main__":
    unittest.main()
