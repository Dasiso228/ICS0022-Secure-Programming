import io
import os
import resource
import string
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

import test_checkpoint2 as cp2
from password_manager import cli, crypto, vault
from password_manager.storage import locked_storage
from password_manager.validation import VaultError, entry_id, password_length, text_field, wipe

MASTER, WRONG, SECRET, ENTRY = cp2.MASTER, cp2.WRONG, cp2.SECRET, cp2.ENTRY
NEW_MASTER = "Another example master passphrase for tests"
NEW_SECRET = "Changed-dummy-password-915?"


def make_vault(home):
    """Create an encrypted vault with one entry in a temporary home directory."""
    master = bytearray(MASTER.encode())
    salt = os.urandom(16)
    key = crypto.derive_key(master, salt)
    try:
        raw = crypto.encrypt_vault({"entries": [dict(ENTRY)]}, key, salt)
    finally:
        wipe(master)
        wipe(key)
    with locked_storage(create=True, home=home) as storage:
        storage.create(raw)


def open_vault(path, master=MASTER):
    """Decrypt a vault file for assertions; return its payload and salt."""
    payload, key, salt = crypto.decrypt_vault(path.read_bytes(), bytearray(master.encode()))
    wipe(key)
    return payload, salt


def tracking(function, results):
    """Wrap a key-derivation function and remember every key it returns."""
    def wrapper(*args):
        results.append(function(*args))
        return results[-1]
    return wrapper


class ValidationTests(unittest.TestCase):
    def test_field_limits_count_utf8_bytes(self):
        self.assertEqual(text_field("a" * 128, "label", 128), "a" * 128)
        self.assertEqual(text_field("é" * 64, "label", 128), "é" * 64)
        for value in ("a" * 129, "é" * 65, "€" * 43):
            with self.subTest(size=len(value.encode())):
                with self.assertRaises(VaultError) as context:
                    text_field(value, "label", 128)
                self.assertEqual(str(context.exception), "label exceeds 128 UTF-8 bytes.")

    def test_required_optional_and_wrong_types(self):
        with self.assertRaises(VaultError) as context:
            text_field("", "label", 128)
        self.assertEqual(str(context.exception), "label must not be empty.")
        self.assertEqual(text_field("", "notes", 4096, required=False), "")
        for value in (None, 42, b"bytes", ["list"]):
            with self.subTest(value=value):
                with self.assertRaises(VaultError) as context:
                    text_field(value, "label", 128)
                self.assertEqual(str(context.exception), "Invalid label.")

    def test_control_and_invisible_characters_rejected_without_echo(self):
        samples = (
            "tab\there", "line\nbreak", "nul\x00byte", "esc\x1b[2J", "del\x7fchar",
            "bidi\u202eexe.txt", "zero\u200bwidth", "nbsp\u00a0space",
        )
        for value in samples:
            with self.subTest(value=ascii(value)):
                with self.assertRaises(VaultError) as context:
                    text_field(value, "password", 1024)
                self.assertEqual(
                    str(context.exception), "Control or non-printable characters in password.",
                )

    def test_prompts_trim_metadata_but_keep_passwords_exact(self):
        with patch("builtins.input", return_value="  Example account  "):
            self.assertEqual(vault.prompt_field("label"), "Example account")
        with patch("builtins.input", return_value=" \t "):
            with self.assertRaises(VaultError):
                vault.prompt_field("username")
        with patch("builtins.input", return_value="   "):
            self.assertEqual(vault.prompt_field("notes"), "")
        with patch.object(vault, "secret_text", return_value="  spaced secret  "):
            self.assertEqual(vault.prompt_field("password"), "  spaced secret  ")

    def test_entry_ids_reject_traversal_and_injection(self):
        self.assertEqual(entry_id("0123456789abcdef" * 2), "0123456789abcdef" * 2)
        samples = (
            "", "A" * 32, "a" * 31, "a" * 33, "../vault.json", "../" + "a" * 29,
            "$(id)" + "a" * 27, "a" * 32 + "\n", "\uff10" * 32, None,
        )
        for value in samples:
            with self.subTest(value=ascii(value)):
                with self.assertRaises(VaultError) as context:
                    entry_id(value)
                self.assertEqual(
                    str(context.exception),
                    "Entry ID must contain 32 lowercase hexadecimal characters.",
                )

    def test_generate_length_is_strict(self):
        self.assertEqual(password_length("12"), 12)
        self.assertEqual(password_length("128"), 128)
        for text in ("11", "129", "0", "-20", "20.0", " 20", "1e2", "\uff12\uff10", "", "twenty"):
            with self.subTest(text=ascii(text)):
                with self.assertRaises(ValueError) as context:
                    password_length(text)
                self.assertEqual(
                    str(context.exception), "Length must be a whole number from 12 to 128.",
                )

    def test_generated_passwords_are_strong_and_unique(self):
        for length in (12, 20, 128):
            password = vault.generate_password(length)
            self.assertEqual(len(password), length)
            for group in (string.ascii_lowercase, string.ascii_uppercase,
                          string.digits, string.punctuation):
                self.assertTrue(any(character in group for character in password))
            text_field(password, "password", 1024)
        self.assertNotEqual(vault.generate_password(), vault.generate_password())
        with self.assertRaises(VaultError) as context:
            vault.generate_password(11)
        self.assertEqual(str(context.exception), "Password length must be from 12 to 128.")

    def test_invalid_arguments_rejected_before_any_prompt(self):
        cases = (
            ["generate", "--length", "11"], ["generate", "--length", "abc"],
            ["update", "a" * 32, "id"], ["update", "a" * 32, "../label"],
            ["delete"], ["show", "a" * 32, "extra"], ["add", "--password", SECRET],
        )
        for argv in cases:
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with redirect_stderr(stderr), self.assertRaises(SystemExit) as context:
                    cli.parser().parse_args(argv)
                self.assertEqual(context.exception.code, 2)
                self.assertIn("Invalid command or arguments", stderr.getvalue())
                self.assertNotIn(SECRET, stderr.getvalue())


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix=".test-vault-", dir=Path.home())
        self.home = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_wipe_overwrites_buffers(self):
        buffer = bytearray(SECRET.encode())
        wipe(buffer)
        self.assertEqual(buffer, bytearray(len(SECRET)))
        wipe(None)

    def test_unlock_wipes_master_and_key_and_clears_entries(self):
        make_vault(self.home)
        master = bytearray(MASTER.encode())
        with patch.object(vault, "master_password", return_value=master):
            with locked_storage(home=self.home) as storage:
                with vault.unlocked(storage) as (payload, key, salt):
                    self.assertEqual(master, bytearray(len(master)))
                    self.assertEqual(payload["entries"][0]["password"], SECRET)
                    held_key, held_payload = key, payload
        self.assertEqual(held_key, bytearray(32))
        self.assertEqual(held_payload["entries"], [])

    def test_secrets_wiped_when_command_fails(self):
        make_vault(self.home)
        with patch.object(vault, "master_password", return_value=bytearray(MASTER.encode())):
            with locked_storage(home=self.home) as storage:
                with self.assertRaises(RuntimeError):
                    with vault.unlocked(storage) as (payload, key, salt):
                        held_key, held_payload = key, payload
                        raise RuntimeError("simulated failure")
        self.assertEqual(held_key, bytearray(32))
        self.assertEqual(held_payload["entries"], [])

    def test_failed_unlock_wipes_master_and_derived_key(self):
        make_vault(self.home)
        master = bytearray(WRONG.encode())
        keys = []
        with patch.object(vault, "master_password", return_value=master), \
                patch.object(crypto, "derive_key", tracking(crypto.derive_key, keys)):
            with locked_storage(home=self.home) as storage:
                with self.assertRaisesRegex(VaultError, "Cannot unlock vault"):
                    with vault.unlocked(storage):
                        self.fail("A wrong password unlocked the vault")
        self.assertEqual(master, bytearray(len(master)))
        self.assertEqual(keys, [bytearray(32)])

    def test_plaintext_buffers_wiped_after_encryption_and_decryption(self):
        master = bytearray(MASTER.encode())
        salt = os.urandom(16)
        key = crypto.derive_key(master, salt)
        wiped = []

        def tracking_wipe(buffer):
            wipe(buffer)
            if buffer is not None:
                wiped.append(buffer)

        try:
            with patch.object(crypto, "wipe", tracking_wipe):
                raw = crypto.encrypt_vault({"entries": [dict(ENTRY)]}, key, salt)
                payload, second_key, _ = crypto.decrypt_vault(raw, master)
                wipe(second_key)
        finally:
            wipe(master)
            wipe(key)
        self.assertEqual(payload["entries"][0]["password"], SECRET)
        self.assertEqual(len(wiped), 2)
        for buffer in wiped:
            self.assertGreater(len(buffer), 0)
            self.assertEqual(buffer, bytearray(len(buffer)))

    def test_init_wipes_master_and_key(self):
        master = bytearray(MASTER.encode())
        keys = []
        storage = Mock()
        storage.exists.return_value = False
        with patch.object(vault, "master_password", return_value=master), \
                patch.object(vault, "derive_key", tracking(vault.derive_key, keys)):
            vault.initialize(storage)
        storage.create.assert_called_once()
        self.assertEqual(master, bytearray(len(master)))
        self.assertEqual(keys, [bytearray(32)])

    def test_change_master_wipes_new_password_and_key(self):
        new_master = bytearray(NEW_MASTER.encode())
        keys = []
        storage = Mock()
        with patch.object(vault, "master_password", return_value=new_master), \
                patch.object(vault, "derive_key", tracking(vault.derive_key, keys)):
            vault.change_master(storage, {"entries": [dict(ENTRY)]})
        self.assertEqual(new_master, bytearray(len(new_master)))
        self.assertEqual(keys, [bytearray(32)])
        saved = storage.save.call_args.args[0]
        payload, key, _ = crypto.decrypt_vault(saved, bytearray(NEW_MASTER.encode()))
        wipe(key)
        self.assertEqual(payload["entries"][0]["password"], SECRET)

    def test_core_dumps_disabled_and_new_files_private(self):
        pid = os.fork()
        if pid == 0:
            try:
                cli.harden_process()
                limits_ok = resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
                os._exit(0 if limits_ok and os.umask(0) == 0o077 else 1)
            except BaseException:
                os._exit(2)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)


class CommandTests(unittest.TestCase):
    setUp = cp2.CliTests.setUp
    tearDown = cp2.CliTests.tearDown
    run_cli = cp2.CliTests.run_cli
    initialize = cp2.CliTests.initialize

    def add_entry(self):
        code, output = self.run_cli(["add"], [
            ("Master password: ", MASTER), ("Label: ", ENTRY["label"]),
            ("Username: ", ENTRY["username"]), ("Entry password: ", SECRET),
            ("Notes: ", ENTRY["notes"]),
        ])
        self.assertEqual(code, 0, output)
        return open_vault(self.vault)[0]["entries"][0]["id"]

    def test_update_replaces_only_the_selected_field(self):
        self.initialize()
        identifier = self.add_entry()
        code, output = self.run_cli(["update", identifier, "password"], [
            ("Master password: ", MASTER), ("Entry password: ", NEW_SECRET),
        ])
        self.assertEqual(code, 0, output)
        self.assertIn("Entry updated.", output)
        self.assertNotIn(NEW_SECRET, output)
        code, output = self.run_cli(["update", identifier, "label"], [
            ("Master password: ", MASTER), ("Label: ", "  Renamed account  "),
        ])
        self.assertEqual(code, 0, output)
        entry = open_vault(self.vault)[0]["entries"][0]
        self.assertEqual(entry["password"], NEW_SECRET)
        self.assertEqual(entry["label"], "Renamed account")
        self.assertEqual(entry["username"], ENTRY["username"])

    def test_delete_requires_exact_confirmation(self):
        self.initialize()
        identifier = self.add_entry()
        before = self.vault.read_bytes()
        for answer in ("no", "YES"):
            code, output = self.run_cli(["delete", identifier], [
                ("Master password: ", MASTER), ("Type yes to confirm: ", answer),
            ])
            self.assertEqual(code, 0, output)
            self.assertIn("Deletion cancelled.", output)
        self.assertEqual(self.vault.read_bytes(), before)
        code, output = self.run_cli(["delete", identifier], [
            ("Master password: ", MASTER), ("Type yes to confirm: ", "yes"),
        ])
        self.assertEqual(code, 0, output)
        self.assertIn("Entry deleted.", output)
        self.assertEqual(open_vault(self.vault)[0]["entries"], [])
        code, output = self.run_cli(["show", identifier], [("Master password: ", MASTER)])
        self.assertEqual(code, 1)
        self.assertIn("Entry not found.", output)

    def test_change_master_reencrypts_the_vault(self):
        self.initialize()
        self.add_entry()
        old_salt = open_vault(self.vault)[1]
        before = self.vault.read_bytes()
        code, output = self.run_cli(["change-master"], [
            ("Master password: ", MASTER), ("New master password: ", NEW_MASTER),
            ("Confirm master password: ", WRONG),
        ])
        self.assertEqual(code, 1)
        self.assertIn("do not match", output)
        self.assertEqual(self.vault.read_bytes(), before)
        code, output = self.run_cli(["change-master"], [
            ("Master password: ", MASTER), ("New master password: ", NEW_MASTER),
            ("Confirm master password: ", NEW_MASTER),
        ])
        self.assertEqual(code, 0, output)
        self.assertIn("Master password changed.", output)
        for secret in (MASTER, NEW_MASTER, SECRET):
            self.assertNotIn(secret, output)
        payload, new_salt = open_vault(self.vault, NEW_MASTER)
        self.assertEqual(payload["entries"][0]["password"], SECRET)
        self.assertNotEqual(new_salt, old_salt)
        code, output = self.run_cli(["list"], [("Master password: ", MASTER)])
        self.assertEqual(code, 1)
        self.assertIn("Cannot unlock vault", output)

    def test_empty_master_password_is_rejected(self):
        self.initialize()
        self.add_entry()
        code, output = self.run_cli(["list"], [("Master password: ", "")])
        self.assertEqual(code, 1)
        self.assertIn("must not be empty", output)
        self.assertNotIn(ENTRY["label"], output)


if __name__ == "__main__":
    unittest.main()
