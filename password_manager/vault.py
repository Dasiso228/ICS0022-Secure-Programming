import secrets
import string
from contextlib import contextmanager
from uuid import uuid4

from .auth import master_password, secret_text
from .crypto import decrypt_vault, derive_key, encrypt_vault
from .validation import (
    FIELD_LIMITS, GENERATED_LENGTH, MAX_ENTRIES, VaultError, entry_id, text_field, wipe,
)

SYMBOLS = string.punctuation
ALPHABET = string.ascii_letters + string.digits + SYMBOLS


def initialize(storage):
    if storage.exists():
        raise VaultError("Vault already exists; init cannot overwrite it.")
    master = key = None
    try:
        master = master_password(new=True)
        salt = secrets.token_bytes(16)
        key = derive_key(master, salt)
        wipe(master)
        storage.create(encrypt_vault({"entries": []}, key, salt))
    finally:
        wipe(master)
        wipe(key)


@contextmanager
def unlocked(storage):
    master = key = payload = None
    try:
        raw = storage.read()
        master = master_password()
        payload, key, salt = decrypt_vault(raw, master)
        wipe(master)
        yield payload, key, salt
    finally:
        wipe(master)
        wipe(key)
        if payload is not None:
            payload["entries"].clear()


def prompt_field(field):
    """Ask for one entry field: metadata is trimmed, a password is kept exactly."""
    if field == "password":
        return secret_text("Entry password: ")
    value = input(f"{field.capitalize()}: ").strip()
    return text_field(value, field, FIELD_LIMITS[field], required=field != "notes")


def add_entry(payload):
    if len(payload["entries"]) >= MAX_ENTRIES:
        raise VaultError("The vault already contains 500 entries.")
    entry = {"id": uuid4().hex}
    for field in FIELD_LIMITS:
        entry[field] = prompt_field(field)
    payload["entries"].append(entry)
    return entry["id"]


def find_entry(payload, identifier):
    """Return a record of the unlocked vault; IDs never become file paths."""
    entry_id(identifier)
    for entry in payload["entries"]:
        if entry["id"] == identifier:
            return entry
    raise VaultError("Entry not found.")


def update_entry(payload, identifier, field):
    if field not in FIELD_LIMITS:
        raise VaultError("Unknown entry field.")
    entry = find_entry(payload, identifier)
    entry[field] = prompt_field(field)


def delete_entry(payload, identifier):
    entry = find_entry(payload, identifier)
    answer = input(f"Delete entry '{entry['label']}'? Type yes to confirm: ")
    if answer != "yes":
        return False
    payload["entries"].remove(entry)
    return True


def change_master(storage, payload):
    """Re-encrypt the whole vault with a new password, a new salt and a new key."""
    master = key = None
    try:
        master = master_password(new=True)
        salt = secrets.token_bytes(16)
        key = derive_key(master, salt)
        wipe(master)
        storage.save(encrypt_vault(payload, key, salt))
    finally:
        wipe(master)
        wipe(key)


def generate_password(length=20):
    low, high = GENERATED_LENGTH
    if not low <= length <= high:
        raise VaultError(f"Password length must be from {low} to {high}.")
    while True:
        password = "".join(secrets.choice(ALPHABET) for _ in range(length))
        if (any(character.islower() for character in password)
                and any(character.isupper() for character in password)
                and any(character.isdigit() for character in password)
                and any(character in SYMBOLS for character in password)):
            return password
