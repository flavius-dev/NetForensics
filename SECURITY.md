# Security policy

## Scope and intent

NetForensics is a defensive tool for offline analysis of evidence the user is
authorized to examine. It does not perform live capture, interception,
credential extraction or any offensive activity, and such features will not be accepted.

## Security design commitments

- Capture files are treated as untrusted input.
- External tools are run with argument lists (never `shell=True`), timeouts and
  isolated temporary directories. TShark runs without name resolution and with a
  throwaway profile. Zeek runs inside WSL2 and writes into a temporary
  directory that is removed afterwards; its raw logs can contain credentials,
  so only an explicit list of fields is imported. A forced exit can leave that
  directory under `<data_dir>/temp`; it is removed at the next start.
- Before storage, URL query values, fragments and user information are masked,
  and summaries of FTP, POP, IMAP, SMTP, Telnet and IRC are omitted. This is
  not complete secret removal: URL paths, host and DNS names are stored as is.
- Extracted files are never executed; external links are never opened automatically.
- Text from captures is shown as plain text in the application and escaped in
  reports, which contain no scripts and name no local folders.
- One instance runs per data folder, so start-up cleanup cannot remove the
  working files of another one.
- No network access, telemetry or uploads by default.
- Logs contain identifiers, not payloads or credentials.
- Original evidence is only opened for reading; its SHA-256 is recorded at import
  and can be re-verified on demand. It is also verified before and after every
  analysis.
- The audit log is hash-chained and append-only at the database level. This is
  **tamper-evident, not tamper-proof**.

## Outside what is protected

- The database, logs and reports are not encrypted; anyone who can read the data
  folder can read them. Protect it with operating system permissions or disk
  encryption.
- `settings.json`, the data folder and the installed TShark and Zeek are trusted.
  Whoever can change them controls what the application runs.
- Dissecting hostile captures is done by TShark and Zeek; keep them up to date.
  They are not sandboxed beyond running as your user (Zeek inside WSL2).
- Dependencies were checked with `pip-audit` on 2026-12-16 with no known
  vulnerabilities. The code review behind these statements was done by the
  project's own authors, not by an independent party.

NetForensics is not a certified forensic tool and makes no claim of legal admissibility.

## Reporting a vulnerability

Please do not open a public issue for security problems. Until a dedicated
contact is published, report privately to the repository owner through the
hosting platform's private vulnerability reporting feature.
Include affected version, reproduction steps and, if possible, a synthetic
(non-sensitive) sample file.
