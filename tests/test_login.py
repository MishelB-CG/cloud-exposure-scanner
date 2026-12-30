import argparse
import io
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from ces import cli
from ces.core import login as core_login
from ces.providers.aws import signin as aws_login
from ces.providers.azure import signin as azure_login
from ces.providers.gcp import signin as gcp_login


def args(**values):
    return argparse.Namespace(**{"profile": None, "login_tenant": None, "credentials": None, **values})


class Aws(unittest.TestCase):
    def command(self, **values):
        given = args(**values)
        with mock.patch.object(core_login, "run") as run:
            aws_login.login(given)
        return run.call_args.args[0], given

    def test_browser_login_uses_its_own_profile(self):
        command, given = self.command(login="browser")
        self.assertEqual(command, ["aws", "login", "--profile", "ces"])
        self.assertEqual(given.profile, "ces")

    def test_device_and_sso(self):
        self.assertEqual(self.command(login="device", profile="p")[0], ["aws", "login", "--profile", "p", "--remote"])
        self.assertEqual(self.command(login="sso-device")[0], ["aws", "sso", "login", "--use-device-code"])

    def test_keys_stay_in_memory(self):
        given = args(login="keys")
        with mock.patch("builtins.input", return_value="AKIAEXAMPLE"), \
                mock.patch.object(aws_login, "getpass", side_effect=["secret", ""]):
            aws_login.login(given)
        self.assertEqual(given.aws_keys["aws_secret_access_key"], "secret")
        self.assertIsNone(given.aws_keys["aws_session_token"])


class Azure(unittest.TestCase):
    def test_cli_method_runs_az(self):
        with mock.patch.object(core_login, "run") as run:
            azure_login.login(args(login="cli", login_tenant="mine.example"))
        self.assertEqual(run.call_args.args[0], ["az", "login", "--tenant", "mine.example"])


class Gcp(unittest.TestCase):
    def test_isolated_configuration_is_revoked_and_removed(self):
        calls = []

        def run(command, env=None):
            calls.append(command)
            if "login" in command:
                (Path(env["CLOUDSDK_CONFIG"]) / "application_default_credentials.json").write_text("{}")

        given = args(login="browser")
        with mock.patch.object(core_login, "run", run):
            logout = gcp_login.login(given)
            credentials = Path(given.credentials)
            self.assertTrue(credentials.exists())
            logout()
        self.assertIn("revoke", calls[-1])
        self.assertFalse(credentials.parent.exists())


class CommandLine(unittest.TestCase):
    def test_methods_per_provider(self):
        parser = cli.build_parser(cli.load_providers())
        self.assertEqual(parser.parse_args(["azure", "-d", "acme.com", "--login", "device"]).login, "device")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["gcp", "-p", "acme-prod", "--login", "keys"])

    def test_missing_program(self):
        with self.assertRaises(ValueError):
            core_login.run(["ces-no-such-program"])
