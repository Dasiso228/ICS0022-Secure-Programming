import argparse
import os
import resource
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from .auth import require_terminal
from .crypto import encrypt_vault
from .storage import locked_storage
from .validation import FIELD_LIMITS, VaultError, entry_id, password_length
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
    result = SafeParser(description="Local password manager: Checkpoint 3.")
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create a vault")
    commands.add_parser("add", help="Add an encrypted entry")
    commands.add_parser("list", help="List entry IDs and labels")
    show = commands.add_parser("show", help="View an entry with its password hidden")
    show.add_argument("entry_id", metavar="ENTRY_ID")
    update = commands.add_parser("update", help="Replace one field of an entry")
    update.add_argument("entry_id", metavar="ENTRY_ID")
    update.add_argument("field", choices=list(FIELD_LIMITS))
    delete = commands.add_parser("delete", help="Delete an entry after confirmation")
    delete.add_argument("entry_id", metavar="ENTRY_ID")
    commands.add_parser("change-master", help="Re-encrypt the vault with a new master password")
    generate = commands.add_parser("generate", help="Print a new random password")
    generate.add_argument(
        "--length", type=password_length, default=20, metavar="N",
        help="12 to 128 characters (default 20)",
    )
    return result


def harden_process():
    """Disable core dumps and keep new files private before any secret is read."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)


def run(args, storage):
    """Run one vault command. Every command except init unlocks the vault first."""
    if args.command == "init":
        initialize(storage)
        print("Vault created.")
        return
    with unlocked(storage) as (payload, key, salt):
        if args.command == "list":
            if not payload["entries"]:
                print("Vault is empty.")
            for entry in payload["entries"]:
                print(f"{entry['id']}{entry['label']}")
        elif args.command == "show":
            entry = find_entry(payload, args.entry_id)
            for field in ("id", "label", "username", "notes"):
                print(f"{field.capitalize()}:{entry[field]}")
            print("Password: [hidden]")
        elif args.command == "add":
            identifier = add_entry(payload)
            storage.save(encrypt_vault(payload, key, salt))
            print(f"Entry added:{identifier}")
        elif args.command == "update":
            update_entry(payload, args.entry_id, args.field)
            storage.save(encrypt_vault(payload, key, salt))
            print("Entry updated.")
        elif args.command == "delete":
            if not delete_entry(payload, args.entry_id):
                print("Deletion cancelled.")
                return
            storage.save(encrypt_vault(payload, key, salt))
            print("Entry deleted.")
        elif args.command == "change-master":
            change_master(storage, payload)
            print("Master password changed.")


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command in RECORD_COMMANDS:
            entry_id(args.entry_id)
        require_terminal()
        harden_process()
        if args.command == "generate":
            print(generate_password(args.length))
            return 0
        with locked_storage(create=args.command == "init") as storage:
            run(args, storage)
        return 0
    except VaultError as error:
        print(f"Error:{error}", file=sys.stderr)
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
