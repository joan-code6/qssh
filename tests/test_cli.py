import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from qssh import cli
from qssh.session import Session, SessionManager


class EditSessionNameTests(unittest.TestCase):
    def test_rejects_reserved_names_and_keeps_session_recoverable(self):
        for invalid_name in ("list", "-server"):
            with self.subTest(name=invalid_name), tempfile.TemporaryDirectory() as directory:
                manager = SessionManager(Path(directory))
                manager.add(Session(name="list", host="example.com", username="user"))
                runner = CliRunner()

                with patch.object(cli, "manager", manager), patch.object(
                    cli.Prompt, "ask", return_value=invalid_name
                ):
                    result = runner.invoke(cli.main, ["edit", "list"])

                self.assertEqual(result.exit_code, 1)
                self.assertIsNotNone(manager.get("list"))

                with patch.object(cli, "manager", manager), patch.object(
                    cli.Prompt, "ask", side_effect=["server", "example.com", "user", "22", "password"]
                ), patch.object(cli.Confirm, "ask", return_value=False):
                    result = runner.invoke(cli.main, ["edit", "list"])

                self.assertEqual(result.exit_code, 0, result.output)
                self.assertIsNotNone(manager.get("server"))

    def test_allows_unchanged_valid_name(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = SessionManager(Path(directory))
            manager.add(Session(name="server", host="example.com", username="user"))

            with patch.object(cli, "manager", manager), patch.object(
                cli.Prompt, "ask", side_effect=["server", "example.com", "user", "22", "password"]
            ), patch.object(cli.Confirm, "ask", return_value=False):
                result = CliRunner().invoke(cli.main, ["edit", "server"])

            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIsNotNone(manager.get("server"))


if __name__ == "__main__":
    unittest.main()
