import io
import json
import os
import string
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import test_checkpoint2 as cp2
import test_checkpoint3_features as cp3
from password_manager import cli, clipboard
from password_manager.validation import VaultError, text_field

MASTER, WRONG, SECRET = cp2.MASTER, cp2.WRONG, cp2.SECRET
FAKE_TOOL = """#!/bin/sh
# Test double for pbcopy, wl-copy and xclip: every clipboard write becomes a new file.
PATH=/usr/bin:/bin
count=$(ls "$CLIPBOARD_LOG" | wc -l)
cat > "$CLIPBOARD_LOG/$((count + 1))"
"""


class ClipboardTests(unittest.TestCase):
    """Runs the program with fake clipboard tools that record what they receive."""
    tearDown = cp2.CliTests.tearDown
    run_cli = cp2.CliTests.run_cli
    initialize = cp2.CliTests.initialize
    add_entry = cp3.CommandTests.add_entry

    def setUp(self):
        cp2.CliTests.setUp(self)
        self.tools = self.home / "bin"
        self.copies = self.home / "clipboard"
        self.tools.mkdir()
        self.copies.mkdir()
        for name in ("pbcopy", "wl-copy", "xclip"):
            tool = self.tools / name
            tool.write_text(FAKE_TOOL)
            tool.chmod(0o700)
        environment = {
            "PATH": f"{self.tools}{os.pathsep}{os.environ.get('PATH', '')}",
            "WAYLAND_DISPLAY": "wayland-test", "CLIPBOARD_LOG": str(self.copies),
        }
        for patcher in (patch.dict(os.environ, environment), patch.object(clipboard, "CLEAR_AFTER", 0)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def clipboard_writes(self):
        files = sorted(self.copies.iterdir(), key=lambda path: int(path.name))
        return [path.read_bytes() for path in files]

    def test_tool_is_chosen_by_desktop_and_fails_closed(self):
        path = str(self.tools)
        cases = (
            ("darwin", {}, ["pbcopy"]),
            ("linux", {"WAYLAND_DISPLAY": "wayland-0"}, ["wl-copy"]),
            ("linux", {"DISPLAY": ":0"}, ["xclip", "-selection", "clipboard"]),
        )
        for platform, environ, expected in cases:
            with self.subTest(platform=platform, environ=environ):
                command = clipboard.clipboard_command(platform, {**environ, "PATH": path})
                self.assertEqual(command, [os.path.join(path, expected[0]), *expected[1:]])
        with self.assertRaisesRegex(VaultError, "No desktop clipboard is available"):
            clipboard.clipboard_command("linux", {"PATH": path})
        with self.assertRaisesRegex(VaultError, "Install wl-copy to use the clipboard"):
            clipboard.clipboard_command("linux", {"WAYLAND_DISPLAY": "wayland-0", "PATH": str(self.copies)})

    def test_copy_wipes_its_temporary_buffer(self):
        received = []

        def fake_run(command, input, **options):
            received.append((input, bytes(input)))

        with patch.object(clipboard.subprocess, "run", fake_run), redirect_stdout(io.StringIO()):
            clipboard.copy_to_clipboard(["fake-tool"], SECRET)
        buffer, content = received[0]
        self.assertEqual(content, SECRET.encode())
        self.assertEqual(buffer, bytearray(len(content)))

    def test_show_copy_puts_password_on_clipboard_and_clears_it(self):
        self.initialize()
        identifier = self.add_entry()
        before = self.vault.read_bytes()
        code, output = self.run_cli(["show", identifier, "--copy"], [("Master password: ", MASTER)])
        self.assertEqual(code, 0, output)
        for text in ("Password: [hidden]", "Password copied to the clipboard.", "Clipboard cleared."):
            self.assertIn(text, output)
        self.assertNotIn(SECRET, output)
        self.assertEqual(self.clipboard_writes(), [SECRET.encode(), b""])
        self.assertEqual(self.vault.read_bytes(), before)
        log = (self.home / ".securepm" / "audit.log").read_text()
        record = json.loads(log.splitlines()[-1])
        self.assertEqual((record["event"], record["outcome"], record["copied"]), ("show", "success", True))
        self.assertNotIn(SECRET, log)

    def test_copy_requires_the_master_password(self):
        self.initialize()
        identifier = self.add_entry()
        code, output = self.run_cli(["show", identifier, "--copy"], [("Master password: ", WRONG)])
        self.assertEqual(code, 1)
        self.assertIn("Cannot unlock vault", output)
        self.assertEqual(self.clipboard_writes(), [])

    def test_missing_clipboard_fails_before_unlock(self):
        self.initialize()
        identifier = self.add_entry()
        error = VaultError("No desktop clipboard is available; nothing was copied.")
        with patch.object(cli, "clipboard_command", side_effect=error):
            code, output = self.run_cli(["show", identifier, "--copy"])
        self.assertEqual(code, 1)
        self.assertIn("Error: No desktop clipboard is available; nothing was copied.", output)
        self.assertNotIn("Master password:", output)

    def test_generate_copies_a_new_password_without_printing_it(self):
        code, output = self.run_cli(["generate", "--length", "32"])
        self.assertEqual(code, 0, output)
        password, cleared = self.clipboard_writes()
        self.assertEqual(cleared, b"")
        text = password.decode()
        self.assertEqual(len(text), 32)
        text_field(text, "password", 1024)
        for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation):
            self.assertTrue(any(character in group for character in text))
        self.assertNotIn(text, output)
        self.assertFalse((self.home / ".securepm").exists())

    def test_ctrl_c_clears_the_clipboard_at_once(self):
        with patch.object(clipboard, "CLEAR_AFTER", 60):
            code, output = self.run_cli(["generate"], [("Press Ctrl+C to clear it now.", "\x03")])
        self.assertEqual(code, 0, output)
        self.assertIn("Clipboard cleared.", output)
        self.assertNotIn("Traceback", output)
        writes = self.clipboard_writes()
        self.assertEqual((len(writes), writes[-1]), (2, b""))

    def test_failing_clipboard_tool_reports_a_generic_error(self):
        for name in ("pbcopy", "wl-copy", "xclip"):
            (self.tools / name).write_text("#!/bin/sh\nexit 1\n")
        code, output = self.run_cli(["generate"])
        self.assertEqual(code, 1)
        self.assertIn("Error: The clipboard tool failed; nothing was copied.", output)
        self.assertNotIn("Traceback", output)


if __name__ == "__main__":
    unittest.main()
