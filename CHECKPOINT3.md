# Checkpoint 3 progress note

Course: ICS0022 Secure Programming. Stage: Checkpoint 3, near-final state (Week 12).

## Implemented since Checkpoint 2

- **Feature-complete commands.** `update ENTRY_ID FIELD`, `delete ENTRY_ID`
  (with the confirmation `yes`), `change-master` (new salt, new key, complete
  re-encryption) and `generate [--length N]` complete the Checkpoint 1 plan.
- **Input validation and sanitization.** Strict argument formats, allow-listed
  field names, trimmed metadata, exact passwords, control and invisible
  characters rejected in every field, byte limits and full re-validation of the
  vault on every load.
- **Secure memory handling.** Master passwords, keys and plaintext buffers are
  mutable buffers wiped in `finally` blocks, also after errors; the master
  password is wiped right after key derivation; core dumps are disabled.
- **Structured logging and secure error handling.** `password_manager/audit.py`
  writes one JSON object per event to `~/.securepm/audit.log` (mode `0600`,
  rotated at 1 MiB). One central handler prints fixed messages without stack
  traces; failures are logged by exception type only.
- **Per-user access control.** Owner, mode and link checks on every opened
  directory and file, and master-password authentication in the same command
  before every record operation. Denied attempts are logged.
- **Integrity before writing.** A vault changed by another program during a
  command is not overwritten.
- **Tests.** 45 automated tests: 15 from Checkpoint 2 and 30 new tests.

## Requirements and evidence

| Checkpoint 3 requirement | Implementation | Evidence |
| --- | --- | --- |
| Feature-complete code | All commands of the Checkpoint 1 plan | README command table; `CommandTests` |
| Secure memory handling completed | `wipe()` of passwords, keys and plaintext; early wipe; disabled core dumps; `umask 077` | `MemoryTests` (8 tests) |
| Full input validation and sanitization on all fields | `argparse` formats, `text_field`, `prompt_field`, `entry_id`, `password_length`, `validate_payload` | `ValidationTests` (8 tests); Checkpoint 2 limit tests |
| Structured logging of key events and secure error handling | `audit.py`; central handler in `cli.main` | `LoggingTests`, `ErrorHandlingTests` |
| Per-user access control on every record operation | `check_directory`, `check_file`, `unlocked()`, `find_entry()` | `AccessControlTests` |
| Test cases written and passing | 45 tests, including validation edge cases and memory checks | `.venv/bin/python -m unittest discover -s tests -v` |
| Draft report | Introduction, Implementation, Security Analysis, Conclusion | `docs/CLI_Password_Manager_Checkpoint3.pdf` |

## Changes to the Checkpoint 1 design

`show` keeps masking the password as required in Checkpoint 2. `update` takes the
name of one field instead of editing all fields. `generate` prints a new password
that is never stored or logged; stored passwords are never printed. The planned
log fields (time, operation and outcome) were extended with the operating-system
user, the entry ID, the changed field name and the exception class. Writes now
compare the vault with the bytes read at unlock. The vault format, cryptographic
parameters and file layout are unchanged.

## Local validation record

- OS and shell: OS - Arch Linux | shell - fish, version 4.9.3
- Python version: Python 3.14.10
- cryptography version: 50.0.2
- Automated tests: Ran 45 tests in 2.899s OK
- Manual run of all commands: passed
- Wrong password, empty password and Ctrl+C: Passed, exit code 130 for Ctrl+C
- Audit log without secrets, mode `0600`: passed
- Vault modified during a command is not overwritten: passed
- GitHub repository URL: https://github.com/Dasiso228/ICS0022-Secure-Programming.git

## Remaining work and limitations

## Project Status and Limitations

The Checkpoint 3 implementation is complete. All planned CLI commands and security controls have been implemented, and all 45 automated tests pass.

The application has several known limitations. It cannot protect against privileged users, debuggers, or malware operating under the same user account. Python cannot guarantee complete removal of sensitive data from memory due to immutable objects and internal copies. The integrity checks do not detect rollback to an older valid vault and cannot completely eliminate race conditions during file replacement.

Stored passwords are intentionally not displayed, and clipboard integration is not supported. Protection against brute-force attacks relies on the computational cost of Argon2id rather than login attempt limits. The application is designed for POSIX systems, but execution on macOS has not been verified.
