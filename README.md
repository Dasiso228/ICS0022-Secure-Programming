# CLI Password Manager

A local command-line password manager for the course ICS0022 Secure Programming
(Tallinn University of Technology, 2026). Every operating-system user keeps
website credentials in a private vault, `~/.securepm/vault.json`, which is
encrypted with AES-256-GCM under a key derived from the master password with
Argon2id. Every command that uses the vault asks for the master password again
and then exits.

Stored passwords are never printed. To use a password, copy it to the desktop
clipboard with `show ENTRY_ID --copy`; the program clears the clipboard after
20 seconds.

The project report is `docs/ICS0022_Final_Report.pdf`.

## Commands

| Command | Behaviour |
| --- | --- |
| `init` | Create a vault after confirming a new master password; an existing vault is never overwritten. |
| `add` | Unlock the vault, ask for the label, username, password and note, and save the entry encrypted. |
| `list` | Unlock the vault and print entry IDs and labels. |
| `show ENTRY_ID` | Unlock the vault and print the entry; the password is shown as `[hidden]`. |
| `show ENTRY_ID --copy` | As `show`, and copy the password to the clipboard for 20 seconds. |
| `update ENTRY_ID FIELD` | Unlock the vault and replace one field: `label`, `username`, `password` or `notes`. |
| `delete ENTRY_ID` | Unlock the vault and delete the entry after the confirmation `yes`. |
| `change-master` | Unlock the vault and re-encrypt it with a new master password, salt and key. |
| `generate [--length N]` | Copy a new random password of 12 to 128 characters (default 20) to the clipboard for 20 seconds. |

Passwords are entered only at hidden prompts and are never command arguments,
so they do not appear in the shell history or the process list. All commands
need an interactive terminal; the program refuses redirected input and output.

## Requirements

- Linux or macOS with a local POSIX file system. The program was developed and
  tested on Arch Linux.
- Python 3.12 or newer and Git.
- For `show --copy` and `generate`: a desktop clipboard tool. On Wayland this is
  `wl-copy` (package `wl-clipboard`), on X11 `xclip`, and on macOS the built-in
  `pbcopy`. Without a clipboard tool these two commands stop with an error and
  copy nothing; all other commands work.

Run the program as the ordinary owner of the vault, without `sudo`. The home
directory and its parent directories must not be writable by other users.

## Installation

On Arch Linux, install Python, Git and the clipboard tool of your session.
`echo $XDG_SESSION_TYPE` prints `wayland` or `x11`:

```sh
sudo pacman -S --needed python python-pip git wl-clipboard   # Wayland
sudo pacman -S --needed python python-pip git xclip          # X11
```

On macOS, install Python 3.12 or newer and Git, for example from python.org or
with Homebrew. `pbcopy` is part of macOS.

Clone the repository, open its root directory and create a virtual environment
with the pinned dependency `cryptography==50.0.2`. Python needs no compilation:

```sh
git clone https://github.com/Dasiso228/ICS0022-Secure-Programming.git
cd ICS0022-Secure-Programming
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m password_manager --help
```

The commands work in bash, zsh and fish. Activating the environment is not
necessary because the commands call `.venv/bin/python` directly.

## User manual

All commands start with `.venv/bin/python -m password_manager`, run from the
repository root.

### Create a vault and add entries

```sh
.venv/bin/python -m password_manager init
.venv/bin/python -m password_manager add
.venv/bin/python -m password_manager list
```

`init` asks for a new master password twice. It must contain at least 15
characters; use a long, unique passphrase. There is no password reset: without
the master password the vault cannot be opened.

`add` asks for the master password, then for the label, username, password and
an optional note. The password prompt does not echo. `add` prints the ID of the
new entry. `list` prints the 32-character ID and the label of every entry.

### View an entry and use its password

Copy an ID from `list` and use it instead of `ENTRY_ID`:

```sh
.venv/bin/python -m password_manager show ENTRY_ID
.venv/bin/python -m password_manager show ENTRY_ID --copy
```

`show` prints the ID, label, username and note; the password is always shown as
`[hidden]`. With `--copy`, the program also copies the password to the
clipboard, closes the vault and waits 20 seconds. Paste the password where you
need it within this time. Then the program clears the clipboard and prints
`Clipboard cleared.`; Ctrl+C clears it at once.

### Generate a password

```sh
.venv/bin/python -m password_manager generate
.venv/bin/python -m password_manager generate --length 32
```

`generate` creates a random password from upper- and lowercase letters, digits
and symbols with Python's `secrets` module and copies it to the clipboard for
20 seconds. It does not print the password and does not use the vault. Paste it
into the website and at the `Entry password:` prompt of `add` or `update`.

### Change or delete entries

```sh
.venv/bin/python -m password_manager update ENTRY_ID password
.venv/bin/python -m password_manager delete ENTRY_ID
.venv/bin/python -m password_manager change-master
```

`update` replaces one field: `label`, `username`, `password` or `notes`.
`delete` asks for confirmation and deletes the entry only after the exact answer
`yes`. `change-master` asks for the old master password and the new one twice,
then re-encrypts the whole vault; the old master password stops working.

### Input rules

- Label, username and password are required; the note is optional and single-line.
- Labels, usernames and notes are trimmed of surrounding spaces. Passwords are
  stored exactly as typed.
- Limits in UTF-8 bytes: label 128, username 256, password and master password
  1024, note 4096. A vault holds at most 500 entries.
- Control and other non-printable characters, such as tabs, line breaks,
  terminal escape sequences, zero-width and bidirectional characters, are
  rejected in every field.
- `ENTRY_ID` must be 32 lowercase hexadecimal characters, `FIELD` one of the four
  field names and `--length` a whole number from 12 to 128.

### Messages and exit codes

Errors are short fixed messages without technical details, for example
`Error: Cannot unlock vault: wrong master password or damaged vault.` A wrong
password and a damaged vault deliberately give the same message.

| Exit code | Meaning |
| --- | --- |
| 0 | Success, also a cancelled deletion |
| 1 | Error; nothing was changed unless the message says otherwise |
| 2 | Invalid command or arguments |
| 130 | Interrupted with Ctrl+C or Ctrl+D |

### Files

The program keeps all its files in the private directory `~/.securepm` (mode
`0700`):

| File | Content |
| --- | --- |
| `vault.json` | Encrypted vault (mode `0600`) |
| `vault.lock` | Lock file that lets only one command use the vault at a time (mode `0600`) |
| `audit.log` | Audit log, one JSON object per event (mode `0600`) |
| `audit.log.1` | Previous audit log after the log reaches 1 MiB |

Keep encrypted backups of `vault.json` yourself. Do not delete the vault to
solve an error: `init` refuses to overwrite it, and the data would be lost.

### Audit log

Every vault command writes one line to `~/.securepm/audit.log`:

```json
{"time":"2026-11-20T16:41:01Z","user":"dan","event":"show","outcome":"denied","error":"AuthenticationError","entry_id":"dc20f6bbc29743a78b481e605ccef210"}
```

A record contains the UTC time, the operating-system user, the command, the
outcome (`success`, `cancelled`, `denied` or `failure`) and, where relevant, the
entry ID, the changed field, `"copied":true` for `show --copy` and the class
name of an error. Passwords, keys, labels, usernames, notes and error messages
are never logged. `generate` and errors that happen before the private directory
is checked are not logged.

## Security design

- **Encryption.** Argon2id derives a 32-byte key from the master password and a
  random 16-byte salt (65,536 KiB memory, 3 passes, 4 lanes). AES-256-GCM
  encrypts all entries together with a new random 12-byte nonce on every save
  and a 16-byte tag. The file header is authenticated as associated data.
- **Master password.** Neither the master password nor a hash of it is stored.
  The key derived with Argon2id opens the vault only if the AES-GCM tag is
  valid, so the tag check verifies the master password.
- **Access control.** Each operating-system user has a separate vault. Every
  opened directory and file is checked for owner, type, mode and link count;
  symbolic links are refused. Every record operation, including `show --copy`,
  requires the master password in the same command; there are no sessions.
- **Input validation.** All arguments and fields follow allow-list rules. The
  vault file is fully validated on every load. The program never uses a shell,
  `eval` or `pickle`; the clipboard tool receives the password on standard input.
- **Memory.** The master password, keys and plaintext buffers are `bytearray`
  objects that are overwritten in `finally` blocks, also after errors. Core
  dumps are disabled. Python cannot erase immutable string copies.
- **Integrity of writes.** A lock covers the whole command. Before a save, the
  program compares the vault on disk with the bytes it read at unlock and saves
  nothing if they differ. New data is synced to a temporary file and atomically
  renamed over the vault.
- **Errors.** One central handler prints fixed messages without stack traces.

## Tests

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The 52 automated tests are in four files:

- `test_checkpoint2.py` (15): encryption round trip, wrong passwords, tampering,
  fresh nonces, limits, permissions, links, locking, failed writes and masking.
- `test_checkpoint3_features.py` (20): input-validation edge cases with exact
  error messages, memory wiping, disabled core dumps, `update`, `delete` and
  `change-master`.
- `test_checkpoint3_security.py` (9): audit log content and absence of secrets,
  private log file, another user's files, the master password for every record
  command, generic errors, Ctrl+C and the integrity check.
- `test_clipboard.py` (8): clipboard tool selection, `show --copy`, `generate`,
  clearing after the timeout and on Ctrl+C, wiping of the copied buffer and
  failures that copy nothing.

The command tests run the program in a pseudo-terminal, in temporary
directories under the home directory, with fake clipboard tools; they never
touch a real vault or the real clipboard. The result of the final test run is
in `docs/test_results.txt`.

## Limitations

The program cannot protect a vault against root, a debugger attached to the
process or malware running as the owner. Python cannot guarantee that every
copy of a secret is erased from memory. While a password is in the clipboard,
other programs of the same desktop session can read it, and a clipboard history
manager may keep a copy; disable clipboard history for this purpose. If the
program is killed during the 20 seconds, the clipboard is not cleared. Someone
who copies the vault can guess master passwords offline; Argon2id makes every
guess slow but cannot protect a weak master password. Restoring an older valid
copy of the vault is not detected.

## Repository contents

- `password_manager/`: the program (`cli.py`, `auth.py`, `vault.py`, `crypto.py`,
  `storage.py`, `clipboard.py`, `audit.py`, `validation.py`).
- `tests/`: the automated tests.
- `docs/ICS0022_Final_Report.pdf` and `.docx`: the project report.
- `docs/test_results.txt`: the output of the final test run.
- `docs/screenshots/`: the figures of the report.
- `docs/CLI_Password_Manager_Checkpoint1.pdf`, `docs/CLI_Password_Manager_Checkpoint2.pdf`,
  `docs/CHECKPOINT2.md`, `docs/CHECKPOINT3.md` and `docs/ICS0022_CP3_Report_Draft.pdf`:
  the documents of the three checkpoints.
