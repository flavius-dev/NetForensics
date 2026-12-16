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
  so only an explicit list of fields is imported. A crash can leave that
  directory under `<data_dir>/temp`.
- Before storage, URL query values, fragments and user information are masked,
  and summaries of FTP, POP, IMAP, SMTP, Telnet and IRC are omitted. This is
  not complete secret removal: URL paths, host and DNS names are stored as is.
- Extracted files are never executed; external links are never opened automatically.
- No network access, telemetry or uploads by default.
- Logs contain identifiers, not payloads or credentials.
- Original evidence is only opened for reading; its SHA-256 is recorded at import
  and can be re-verified on demand. It is also verified before and after every
  analysis.
- The audit log is hash-chained and append-only at the database level. This is
  **tamper-evident, not tamper-proof**.

NetForensics is not a certified forensic tool and makes no claim of legal admissibility.

## Reporting a vulnerability

Please do not open a public issue for security problems. Until a dedicated
contact is published, report privately to the repository owner through the
hosting platform's private vulnerability reporting feature.
Include affected version, reproduction steps and, if possible, a synthetic
(non-sensitive) sample file.
