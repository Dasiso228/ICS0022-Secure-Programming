import io
import json
import os
import stat
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

import test_checkpoint2 as cp2
import test_checkpoint3_features as cp3
from password_manager import cli
from password_manager import storage as storage_module
from password_manager.audit import user_name
from password_manager.storage import check_file, locked_storage
from password_manager.validation import VaultError

MASTER, WRONG, SECRET, ENTRY = cp2.MASTER, cp2.WRONG, cp2.SECRET, cp2.ENTRY
NEW_MASTER, NEW_SECRET = cp3.NEW_MASTER, cp3.NEW_SECRET


class CliCase(unittest.TestCase):
    """Reuses the pseudo-terminal helpers of the earlier test files."""
    setUp = cp2.CliTests.setUp
    tearDown = cp2.CliTests.tearDown
    run_cli = cp2.CliTests.run_cli
    initialize = cp2.CliTests.initialize
    add_entry = cp3.CommandTests.add_entry

    def log_records(self):
        path = self.home / ".securepm" / "audit.log"
        return [json.loads(line) for line in path.read_text().splitlines()]


class LoggingTests(CliCase):
    def test_log_records_who_did_what_and_when(self):
        self.initialize()
        identifier = self.add_entry()
        steps = (
            (["list"], [("Master password: ", MASTER)]),
            (["show", identifier], [("Master password: ", MASTER)]),
            (["update", identifier, "username"],
             [("Master password: ", MASTER), ("Username: ", "new-user")]),
            (["delete", identifier],
             [("Master password: ", MASTER), ("Type yes to confirm: ", "no")]),
            (["show", identifier], [("Master password: ", WRONG)]),
        )
        for argv, dialogue in steps:
            self.run_cli(argv, dialogue)
        records = self.log_records()
        self.assertEqual(
            [(record["event"], record["outcome"], record.get("entry_id")) for record in records],
            [
                ("init", "success", None), ("add", "success", identifier),
                ("list", "success", None), ("show", "success", identifier),
                ("update", "success", identifier), ("delete", "cancelled", identifier),
                ("show", "denied", identifier),
            ],
        )
        for record in records:
            self.assertRegex(record["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
            self.assertEqual(record["user"], user_name())
        self.assertEqual(records[4]["field"], "username")
        self.assertEqual(records[-1]["error"], "AuthenticationError")

    def test_log_never_contains_secrets_or_entry_contents(self):
        self.initialize()
        identifier = self.add_entry()
        self.run_cli(["update", identifier, "password"],
                     [("Master password: ", MASTER), ("Entry password: ", NEW_SECRET)])
        self.run_cli(["list"], [("Master password: ", WRONG)])
        self.run_cli(["change-master"], [
            ("Master password: ", MASTER), ("New master password: ", NEW_MASTER),
            ("Confirm master password: ", NEW_MASTER),
        ])
        text = (self.home / ".securepm" / "audit.log").read_text()
        self.assertEqual(len(text.splitlines()), 5)
        for value in (MASTER, WRONG, NEW_MASTER, SECRET, NEW_SECRET,
                      ENTRY["label"], ENTRY["username"], ENTRY["notes"]):
            self.assertNotIn(value, text)

    def test_log_file_is_private_bounded_and_never_followed(self):
        self.initialize()
        log = self.home / ".securepm" / "audit.log"
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
        with locked_storage(home=self.home) as storage:
            for _ in range(3):
                storage.append("audit.log", b"x" * 60 + b"\n", 100)
        self.assertEqual(log.read_bytes(), b"x" * 60 + b"\n")
        older = self.home / ".securepm" / "audit.log.1"
        self.assertEqual(stat.S_IMODE(older.stat().st_mode), 0o600)
        target = self.home / "target"
        target.write_text("unchanged")
        target.chmod(0o600)
        log.unlink()
        log.symlink_to(target)
        code, output = self.run_cli(["list"], [("Master password: ", MASTER)])
        self.assertEqual(code, 0, output)
        self.assertIn("Warning: the audit log could not be written.", output)
        self.assertEqual(target.read_text(), "unchanged")


class AccessControlTests(CliCase):
    def test_another_os_user_cannot_use_the_vault(self):
        self.initialize()
        before = self.vault.read_bytes()
        other_user = os.getuid() + 1
        with patch.object(storage_module.os, "getuid", return_value=other_user):
            with self.assertRaises(VaultError):
                with locked_storage(home=self.home):
                    self.fail("Another user opened the vault directory")
        fd = os.open(self.vault, os.O_RDONLY)
        try:
            with patch.object(storage_module.os, "getuid", return_value=other_user):
                with self.assertRaises(VaultError):
                    check_file(fd)
        finally:
            os.close(fd)
        self.assertEqual(self.vault.read_bytes(), before)

    def test_every_record_command_requires_the_master_password(self):
        self.initialize()
        identifier = self.add_entry()
        before = self.vault.read_bytes()
        commands = (
            ["list"], ["show", identifier], ["add"], ["update", identifier, "notes"],
            ["delete", identifier], ["change-master"],
        )
        for argv in commands:
            with self.subTest(command=argv[0]):
                code, output = self.run_cli(argv, [("Master password: ", WRONG)])
                self.assertEqual(code, 1)
                self.assertIn("Cannot unlock vault", output)
                for value in (ENTRY["label"], ENTRY["username"], ENTRY["notes"], SECRET, WRONG):
                    self.assertNotIn(value, output)
                self.assertEqual(self.vault.read_bytes(), before)
        denied = [record["event"] for record in self.log_records() if record["outcome"] == "denied"]
        self.assertEqual(denied, [argv[0] for argv in commands])

    def test_unknown_entry_is_refused_without_changes(self):
        self.initialize()
        self.add_entry()
        before = self.vault.read_bytes()
        missing = "f" * 32
        for argv in (["show", missing], ["update", missing, "label"], ["delete", missing]):
            with self.subTest(command=argv[0]):
                code, output = self.run_cli(argv, [("Master password: ", MASTER)])
                self.assertEqual(code, 1)
                self.assertIn("Entry not found.", output)
        self.assertEqual(self.vault.read_bytes(), before)
        failures = [record for record in self.log_records() if record["outcome"] == "failure"]
        self.assertEqual([record["entry_id"] for record in failures], [missing] * 3)


class ErrorHandlingTests(CliCase):
    def test_unexpected_error_is_generic_and_logged_by_type_only(self):
        cp3.make_vault(self.home)
        detail = "internal detail /etc/shadow " + SECRET
        stderr = io.StringIO()
        with patch.object(cli, "require_terminal"), patch.object(cli, "harden_process"), \
                patch.object(storage_module.Path, "home", return_value=self.home), \
                patch.object(cli, "run", side_effect=RuntimeError(detail)), \
                redirect_stderr(stderr):
            code = cli.main(["list"])
        self.assertEqual(code, 1)
        self.assertEqual(stderr.getvalue(), "Error: operation failed; success was not confirmed.\n")
        record = self.log_records()[-1]
        self.assertEqual(
            (record["event"], record["outcome"], record["error"]), ("list", "failure", "RuntimeError"),
        )
        self.assertNotIn("shadow", json.dumps(record))

    def test_ctrl_c_is_handled_without_traceback(self):
        self.initialize()
        before = self.vault.read_bytes()
        code, output = self.run_cli(["list"], [("Master password: ", "\x03")])
        self.assertEqual(code, 130)
        self.assertIn("Operation interrupted", output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(self.vault.read_bytes(), before)
        self.assertEqual(self.log_records()[-1]["error"], "KeyboardInterrupt")

    def test_vault_changed_on_disk_is_not_overwritten(self):
        cp3.make_vault(self.home)
        with locked_storage(home=self.home) as storage:
            with self.assertRaises(VaultError):
                storage.save(b"not read first")
            storage.read()
            with self.vault.open("ab") as stream:
                stream.write(b"1")
            with self.assertRaisesRegex(VaultError, "changed on disk"):
                storage.save(b"new encrypted data")
        self.assertTrue(self.vault.read_bytes().endswith(b"1"))
        self.assertEqual(list(self.vault.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
