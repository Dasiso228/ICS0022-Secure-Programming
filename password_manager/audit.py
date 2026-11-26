"""Structured audit log: one JSON object per line in ~/.securepm/audit.log."""
import json
import os
import pwd
import sys
from datetime import datetime, timezone

from .validation import VaultError

LOG = "audit.log"
MAX_LOG = 1024 * 1024


def user_name():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


def audit(storage, event, outcome, **details):
    """Record who did what, when and with which result.

    Callers pass only fixed words, validated entry IDs, field names and exception
    class names. Passwords, keys, entry contents and error messages are never logged.
    """
    record = {
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": user_name(),
        "event": event,
        "outcome": outcome,
        **details,
    }
    # json.dumps escapes line breaks and control characters, so one event is one line.
    line = json.dumps(record, separators=(",", ":")) + "\n"
    try:
        storage.append(LOG, line.encode("ascii"), MAX_LOG)
    except (OSError, VaultError):
        print("Warning: the audit log could not be written.", file=sys.stderr)
