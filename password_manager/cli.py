import argparse
import os
import resource
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from .audit import audit
from .auth import require_terminal
from .clipboard import CLEAR_AFTER, clear_after, clipboard_command, copy_to_clipboard
from .crypto import encrypt_vault
from .storage import locked_storage
from .validation import AuthenticationError, FIELD_LIMITS, VaultError, entry_id, password_length
from .vault import (
    add_entry, change_master, delete_entry, find_entry, generate_password, initialize,
    unlocked, update_entry,
)

RECORD_COMMANDS = {"show", "update", "delete"}


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid command or arguments. Use --help.\n")


def parser():
    result = SafeParser(
        description="Local command-line password manager with an encrypted vault.",
        epilog="Passwords are never printed. 'show ENTRY_ID --copy' copies a stored password "
               f"to the clipboard and clears the clipboard after {CLEAR_AFTER} seconds.",
    )
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create a vault")
    commands.add_parser("add", help="Add an encrypted entry")
    commands.add_parser("list", help="List entry IDs and labels")
    show = commands.add_parser("show", help="View an entry; the password stays hidden")
    show.add_argument("entry_id", metavar="ENTRY_ID")
    show.add_argument(
        "--copy", action="store_true",
        help=f"copy the password to the clipboard for {CLEAR_AFTER} seconds",
    )
    update = commands.add_parser("update", help="Replace one field of an entry")
    update.add_argument("entry_id", metavar="ENTRY_ID")
    update.add_argument("field", choices=list(FIELD_LIMITS))
    delete = commands.add_parser("delete", help="Delete an entry after confirmation")
    delete.add_argument("entry_id", metavar="ENTRY_ID")
    commands.add_parser("change-master", help="Re-encrypt the vault with a new master password")
    generate = commands.add_parser("generate", help="Copy a new random password to the clipboard")
    generate.add_argument(
        "--length", type=password_length, default=20, metavar="N",
        help="12 to 128 characters (default 20)",
    )
    return result


def harden_process():
    """Disable core dumps and keep new files private before any secret is read."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)


def run(args, storage, tool=None):
    """Run one vault command and return its outcome and safe details for the audit log.

    Every command except init unlocks the vault first.
    """
    if args.command == "init":
        initialize(storage)
        print("Vault created.")
        return "success", {}
    with unlocked(storage) as (payload, key, salt):
        if args.command == "list":
            if not payload["entries"]:
                print("Vault is empty.")
            for entry in payload["entries"]:
                print(f"{entry['id']}  {entry['label']}")
            return "success", {}
        elif args.command == "show":
            entry = find_entry(payload, args.entry_id)
            for field in ("id", "label", "username", "notes"):
                print(f"{field.capitalize()}: {entry[field]}")
            print("Password: [hidden]")
            if tool is None:
                return "success", {"entry_id": args.entry_id}
            copy_to_clipboard(tool, entry["password"])
            return "success", {"entry_id": args.entry_id, "copied": True}
        elif args.command == "add":
            identifier = add_entry(payload)
            storage.save(encrypt_vault(payload, key, salt))
            print(f"Entry added: {identifier}")
            return "success", {"entry_id": identifier}
        elif args.command == "update":
            update_entry(payload, args.entry_id, args.field)
            storage.save(encrypt_vault(payload, key, salt))
            print("Entry updated.")
            return "success", {"entry_id": args.entry_id, "field": args.field}
        elif args.command == "delete":
            if not delete_entry(payload, args.entry_id):
                print("Deletion cancelled.")
                return "cancelled", {"entry_id": args.entry_id}
            storage.save(encrypt_vault(payload, key, salt))
            print("Entry deleted.")
            return "success", {"entry_id": args.entry_id}
        elif args.command == "change-master":
            change_master(storage, payload)
            print("Master password changed.")
            return "success", {}


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command in RECORD_COMMANDS:
            entry_id(args.entry_id)
        require_terminal()
        harden_process()
        copying = args.command == "generate" or getattr(args, "copy", False)
        # Find the clipboard before any password is requested, so nothing is unlocked in vain.
        tool = clipboard_command() if copying else None
        if args.command == "generate":
            copy_to_clipboard(tool, generate_password(args.length))
        else:
            with locked_storage(create=args.command == "init") as storage:
                try:
                    outcome, details = run(args, storage, tool)
                except BaseException as error:
                    # Log the failure by exception type only; messages may contain details.
                    outcome = "denied" if isinstance(error, AuthenticationError) else "failure"
                    target = {"entry_id": args.entry_id} if args.command in RECORD_COMMANDS else {}
                    audit(storage, args.command, outcome, error=type(error).__name__, **target)
                    raise
                audit(storage, args.command, outcome, **details)
        if tool is not None:
            # The vault is already closed and its key wiped while the program waits.
            clear_after(tool)
        return 0
    except VaultError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nOperation interrupted; check vault state before retrying.", file=sys.stderr)
        return 130
    except UnsupportedAlgorithm:
        print("Error: the cryptographic backend does not support the required scheme.", file=sys.stderr)
        return 1
    except (OSError, MemoryError):
        print("Error: a system operation failed; check vault state before retrying.", file=sys.stderr)
        return 1
    except Exception:
        print("Error: operation failed; success was not confirmed.", file=sys.stderr)
        return 1
