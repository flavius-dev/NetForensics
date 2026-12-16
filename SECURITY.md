# Security policy

## Scope and intent

NetForensics is a defensive tool for offline analysis of evidence the user is
authorized to examine. It does not perform live capture, interception,
credential extraction or any offensive activity, and such features will not be accepted.

## Security design commitments

- Capture files are treated as untrusted input.
- External tools are run with argument lists (never `shell=True`), timeouts and
  isolated temporary directories. *(Phase 3+)*
- Extracted files are never executed; external links are never opened automatically.
- No network access, telemetry or uploads by default.
- Logs contain identifiers, not payloads or credentials.
- Original evidence is only opened for reading; its SHA-256 is recorded at import
  and can be re-verified on demand. Verification before and after every analysis
  arrives with analysis itself *(Phase 3+)*.
- The audit log is hash-chained and append-only at the database level. This is
  **tamper-evident, not tamper-proof**.

NetForensics is not a certified forensic tool and makes no claim of legal admissibility.

## Reporting a vulnerability

Please do not open a public issue for security problems. Until a dedicated
contact is published, report privately to the repository owner through the
hosting platform's private vulnerability reporting feature.
Include affected version, reproduction steps and, if possible, a synthetic
(non-sensitive) sample file.
