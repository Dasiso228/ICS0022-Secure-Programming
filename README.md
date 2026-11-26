# CLI Password Manager

Secure Programming, ICS0022. Checkpoint 3: feature-complete, near-final version.

## Scope and current status

A local command-line password manager for one user per operating-system account.
The design targets Linux and macOS and stores the encrypted vault at
`~/.securepm/vault.json`. Each command accessing an existing vault authenticates
again and then exits.

Checkpoint 3 completes every command planned in Checkpoint 1 and adds a
structured audit log, an integrity check before every write, stricter input
handling and a larger test suite. Cloud synchronisation, shared accounts, a web
interface and password recovery remain outside the project scope.

| Command | Behaviour |
| --- | --- |
| `init` | Confirm a new master password and create a vault without overwriting one. |
| `add` | Authenticate, prompt for an entry and save it encrypted. |
| `list` | Authenticate and print only entry IDs and labels. |
| `show ENTRY_ID` | Authenticate and print metadata; the password is always `[hidden]`. |
| `update ENTRY_ID FIELD` | Authenticate and replace one field: `label`, `username`, `password` or `notes`. |
| `delete ENTRY_ID` | Authenticate, ask for the confirmation `yes` and delete the entry. |
| `change-master` | Authenticate, confirm a new master password and re-encrypt the vault with a new salt and key. |
| `generate [--length N]` | Print a new random password of 12 to 128 characters (default 20). It does not access the vault. |

The command prefix is `.venv/bin/python -m password_manager`.
Labels, usernames, passwords and notes are entered through prompts. Passwords
are not command arguments. Password input does not echo; the program aborts if
hidden input is unavailable. All commands require an interactive terminal.

Changes to the Checkpoint 1 plan: `show` masks the password, as required in
Checkpoint 2. `update` takes the name of one field and replaces only that field.
Stored passwords are never printed; `generate` prints only a new password that is
not stored anywhere. The audit log records the operating-system user and the
entry ID in addition to the planned time, operation and outcome.

## Requirements and setup

Use Python 3.12 or newer, Git and a local POSIX filesystem. Run the application
as the ordinary owner, without `sudo`. The user home and its parent directories
must not be writable by another non-root user. The private `.securepm` directory
must belong to the user and have mode `0700`.

On Arch Linux, install the system packages:

```sh
sudo pacman -Syu --needed python python-pip git
```

On macOS, first install Python 3.12 or newer and Git. macOS is a design target;
native macOS execution has not been verified.

Clone this repository and open its root directory. Python needs no compilation
step. Create the environment and install the pinned dependency:

```sh
python3 --version
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m password_manager --help
```

These commands also work in fish. Activation is unnecessary because the commands
use the environment's Python directly. For optional fish activation, use
`source .venv/bin/activate.fish`.

## Run

```sh
.venv/bin/python -m password_manager init
.venv/bin/python -m password_manager add
.venv/bin/python -m password_manager list
```

Copy a 32-character ID from `list` and use it instead of `ENTRY_ID`:

```sh
.venv/bin/python -m password_manager show ENTRY_ID
.venv/bin/python -m password_manager update ENTRY_ID password
.venv/bin/python -m password_manager delete ENTRY_ID
.venv/bin/python -m password_manager change-master
.venv/bin/python -m password_manager generate --length 24
```

A new master password must contain at least 15 characters and at most 1024
UTF-8 bytes. Use a long, unique passphrase. Each command requests the master
password independently. There is no password reset. Do not delete an existing
vault to resolve an error. Repeated `init` refuses to overwrite it.

## Storage and authentication

- `cryptography==50.0.2` supplies Argon2id and AES-256-GCM.
- Argon2id: 32-byte key, random 16-byte salt, 65536 KiB memory, 3 passes, 4 lanes.
- AES-GCM: fresh random 12-byte nonce on every save, full 16-byte tag.
- The entire `entries` payload is encrypted, including IDs, labels, usernames,
  passwords and notes. The outer JSON contains only `version`, `kdf`, `salt`,
  `nonce` and `ciphertext`. Base64 is encoding, not encryption.
- Every header field except `ciphertext` is authenticated as canonical JSON
  associated data. The ciphertext field contains the encrypted payload and tag.
- Successful tag verification authenticates the master-password-derived key.
  No separate password hash, master password or encryption key is stored.
- `change-master` requires the old password, generates a new salt and nonce and
  re-encrypts the whole vault with the new key.
- Wrong passwords or a failed authentication tag reveal no entries and do not
  save changes. Their error message is deliberately the same.
- The directory uses mode `0700`; vault, persistent lock, audit log and encrypted
  temporary files use `0600`. Descriptor-based operations reject symlinks,
  unexpected file types and hard links. Entry labels never become paths.
- A persistent advisory lock covers the whole command. Before an update, the
  vault is read again and compared with the bytes read at unlock; if another
  program changed it during the command, nothing is saved. Updates sync encrypted
  temporary data before atomic replacement and then sync the directory.

## Input validation

- Command arguments are parsed by `argparse` with a generic error message.
  `ENTRY_ID` must be 32 lowercase hexadecimal characters, `FIELD` must be one of
  the four entry fields and `--length` must be a whole number from 12 to 128.
- Labels, usernames and notes are trimmed of surrounding spaces. Passwords are
  stored exactly as typed. Label, username and password must not be empty.
- Every field rejects control and other non-printable characters, including
  escape sequences, tabs, line breaks, zero-width and bidirectional characters.
  Output therefore cannot contain terminal control sequences.
- Limits: 8 MiB outer file, 500 entries, 128 UTF-8 bytes per label, 256 per
  username, 1024 per password, and 4096 per note.
- The vault file is checked again on every load: strict JSON without duplicate
  keys, exact header and entry structure, fixed KDF settings and field limits.
- Deletion requires the exact answer `yes`. The program never uses a shell,
  `eval` or `pickle`, so input cannot become a command.

## Audit log

Key events are written to `~/.securepm/audit.log` (mode `0600`) as one JSON
object per line: UTC time, operating-system user, event, outcome and, where
relevant, the entry ID, the changed field name or the exception class.

```json
{"time":"2026-11-18T21:23:56Z","user":"danila","event":"show","outcome":"denied","error":"AuthenticationError","entry_id":"02c12a2975d445d99476007ef0a6a149"}
```

Outcomes are `success`, `cancelled`, `denied` (wrong master password or failed
authentication) and `failure`. Passwords, keys, labels, usernames, notes and
error messages are never logged. JSON encoding keeps every event on one line.
When the file exceeds 1 MiB, it is renamed to `audit.log.1` and a new file is
started. Failures before the private directory is verified (invalid arguments,
missing vault directory, busy lock) and `generate` are not logged. If the log
cannot be written, the command prints a warning and continues.

## Error handling and access control

- Every error ends in one handler in `cli.main`, which prints a fixed message
  and an exit code: 0 success, 1 error, 2 invalid arguments, 130 interrupted.
  Stack traces and exception details are never shown. Ctrl+C and Ctrl+D are
  handled without a traceback.
- Each operating-system user has a separate vault in their own home directory. On
  every file access, the program checks the owner, type, mode and link count of
  the opened descriptor and refuses directories or files of another user.
- Every record operation (`list`, `show`, `add`, `update`, `delete`,
  `change-master`) first unlocks the vault with the master password in the same
  command. There are no sessions or cached keys. Records are found only by ID
  inside the authenticated vault. Denied attempts are logged.
- Brute-force protection is provided by the cost of Argon2id, not by a retry
  counter: an attacker who can run commands as the owner can also copy the vault
  and guess offline, so a local counter would not add real protection.

## Memory handling

- The master password and derived keys are kept in `bytearray` buffers and
  overwritten with zeros in `finally` blocks, also after errors. The master
  password is wiped immediately after key derivation.
- Decrypted and serialised plaintext buffers are wiped after use. Entries are
  cleared from the payload when a command ends.
- Core dumps are disabled and the file-creation mask is `077` before any secret
  is read. Secrets are never accepted as arguments, printed or logged.
- CPython cannot guarantee erasure of immutable strings, bytes or library
  copies; swap and hibernation protection depend on the host (use encrypted swap).

## Tests

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The 45 tests are in three files:

- `test_checkpoint2.py` (15): encrypted round trips, persistence, wrong passwords,
  modified ciphertext and headers, fresh nonces, input limits, permissions,
  symlinks, hard links, locking, failed writes, exclusive creation and masking.
- `test_checkpoint3_features.py` (21): input-validation edge cases, memory
  handling (wiping, core dumps) and the `update`, `delete`, `change-master` and
  `generate` commands.
- `test_checkpoint3_security.py` (9): audit log content and absence of secrets,
  private bounded log file, another user's vault, wrong passwords for every record
  command, unknown entries, generic errors, Ctrl+C and the integrity check.

The CLI tests use a pseudo-terminal. They create temporary directories under the
current user's home and remove them afterward; they do not use the real
`~/.securepm` vault. Test credentials are artificial fixtures.

## Limitations and next work

This is a coursework project, not a security-audited production product.
The application does not protect against root, a debugger, or malware
running as the owner. Stored passwords are never displayed, and there is no
clipboard integration, so the vault stores credentials but does not reveal them.

The lock coordinates cooperating commands. The integrity check detects changes
made by other programs during a command, but a change in the short moment
between the check and the replacement is not detected. An error after atomic
replacement may mean the new file exists but its durability could not be
confirmed; check the vault before retrying. An abrupt process termination
can leave an encrypted temporary file. Rollback to an older valid vault is not
detected. Keeping encrypted backups is the user's responsibility.

The design documents are in the `docs` directory. See `CHECKPOINT2.md` and
`CHECKPOINT3.md` for the progress notes.
