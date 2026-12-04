import os
import shutil
import subprocess
import sys
import time

from .validation import VaultError, wipe

CLEAR_AFTER = 20
TOOLS = {
    "macos": ["pbcopy"],
    "wayland": ["wl-copy"],
    "x11": ["xclip", "-selection", "clipboard"],
}


def clipboard_command(platform=sys.platform, environ=os.environ):
    """Choose the clipboard tool of the current desktop; fail closed without one."""
    if platform == "darwin":
        desktop = "macos"
    elif environ.get("WAYLAND_DISPLAY"):
        desktop = "wayland"
    elif environ.get("DISPLAY"):
        desktop = "x11"
    else:
        raise VaultError("No desktop clipboard is available; nothing was copied.")
    program, *options = TOOLS[desktop]
    path = shutil.which(program, path=environ.get("PATH"))
    if path is None:
        raise VaultError(f"Install {program} to use the clipboard; nothing was copied.")
    return [path, *options]


def write(command, data, failure):
    """Give data to the clipboard tool on standard input, never as an argument or via a shell."""
    try:
        subprocess.run(
            command, input=data, check=True, timeout=10,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        raise VaultError(failure) from None


def copy_to_clipboard(command, password):
    """Copy a password; the temporary byte buffer is wiped afterwards."""
    data = bytearray(password, "utf-8")
    try:
        write(command, data, "The clipboard tool failed; nothing was copied.")
    finally:
        wipe(data)
    print("Password copied to the clipboard.")


def clear_after(command):
    """Wait, then overwrite the clipboard; Ctrl+C clears it at once."""
    print(f"The clipboard will be cleared in {CLEAR_AFTER} seconds. "
          "Press Ctrl+C to clear it now.", flush=True)
    try:
        time.sleep(CLEAR_AFTER)
    except KeyboardInterrupt:
        print()
    write(command, b"", "The clipboard could not be cleared; clear it manually.")
    print("Clipboard cleared.")
