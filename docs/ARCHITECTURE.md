# Architecture

Status: describes what exists after **Phase 2**. Planned parts are marked as such.

## Layers

```
desktop/  (PySide6 UI)          -> depends on app, storage (read models)
app/      (entry, bootstrap)    -> composition root, builds AppContext
config/   (settings)            -> no Qt, no DB
storage/  (SQLite, migrations,  -> no Qt
           repositories)
core/     (forensic engine)     -> cases, evidence, audit; no Qt
                                    PLANNED: engines, normalization, correlation,
                                    timeline, detection
reporting/                      -> PLANNED (Phase 8)
```

Rules: the forensic engine and storage never import Qt, so they are testable
without a GUI. The UI receives its dependencies (e.g. a stats provider) by
injection instead of opening database connections on its own.

## Package layout

The project uses a `src/` layout (`src/netforensics/...`) instead of top-level
folders. This guarantees that tests run against the installed package, avoids
accidental imports from the working directory, and keeps PyInstaller
packaging straightforward. Module boundaries match the original plan.

## Startup sequence

1. `app.main.main()` creates the `QApplication` (Fusion style + stylesheet).
2. `app.bootstrap.bootstrap()`:
   - loads settings (env var > `settings.json` > defaults), raising
     `ConfigError` on invalid values instead of silently falling back;
   - creates the data directory tree (`logs/`, `temp/`, `cases/`);
   - configures JSON-lines logging;
   - applies database migrations.
3. `MainWindow` is built with the resulting `AppContext`.

Startup errors are shown in a dialog and the app exits with code 2.

## Settings

| Setting | Env var | Default |
|---|---|---|
| `data_dir` | `NETFORENSICS_DATA_DIR` | `%LOCALAPPDATA%\NetForensics` (Windows), `~/.local/share/netforensics` (Linux) |
| `log_level` | `NETFORENSICS_LOG_LEVEL` | `INFO` |
| settings file location | `NETFORENSICS_CONFIG_DIR` | `%APPDATA%\NetForensics\settings.json` |

## Database

SQLite, one file: `<data_dir>/netforensics.db`.

- Connections: autocommit + explicit `BEGIN IMMEDIATE` transactions,
  `foreign_keys=ON`, `journal_mode=WAL`, `synchronous=NORMAL`.
- One connection per thread; background workers open their own.
- Migrations: `storage/migrations/NNNN_name.sql`, applied in order, each in a
  transaction together with `PRAGMA user_version`. A database newer than the
  application is refused.

### Schema v1 (tables)

| Table | Purpose |
|---|---|
| `cases` | Investigation container |
| `evidence` | Evidence metadata: original path, size, format, SHA-256 at import, verification status |
| `analysis_runs` | One analysis of one evidence file: config, tool versions, hash before/after |
| `packets` | TShark metadata per frame (no payloads) |
| `connections` | Zeek/derived connections |
| `events` | Unified normalized event model, with `correlation_method` (`none`/`exact`/`strong`/`probabilistic`) and optional frame reference |
| `findings` | Detection results with severity, confidence, explanation, limitations |
| `finding_evidence` | Links a finding to exactly one packet, event or connection |
| `audit_log` | Hash-chained, append-only (triggers block UPDATE/DELETE) |

Conventions: record timestamps are ISO-8601 UTC text; network timestamps are
integer nanoseconds since epoch (UTC) plus the original text from the source
tool. Referenced rows cannot be deleted (foreign keys without cascade).

## Evidence handling

- Originals stay in place (they are not copied into the data directory) and are
  opened read-only. The database holds path, size, format and SHA-256 at import.
- Format is decided by content. Only the pcap file header or the first pcapng
  section header is validated; packet records are not walked, so damage further
  into a file is not detected at import.
- A size or modification-time change during hashing aborts the operation.
- Import needs an open case; identical content is rejected within one case.
- Verification records `match`, `mismatch`, `missing` or `error`. The hash taken
  at import is never overwritten. Cancelled operations record nothing.
- A moved or renamed original shows as `missing`; relinking is not supported yet.

## Audit log

Each entry hash is SHA-256 of a canonical JSON array: format tag
(`netforensics-audit-v1`), entry ID, timestamp, action, entity type and ID,
stored details text and previous hash (64 zeros for the first entry). Changes
and their audit entries are written in one transaction.

Actions: `case.created`, `case.updated`, `case.status_changed`,
`evidence.imported`, `evidence.verified`. Rejected imports are not recorded.
Details contain file paths and case text, which may include personal data.

The triggers and hash chain make tampering **evident**, not impossible: anyone
with write access can recompute the whole chain, and deleting the newest entries
leaves a consistent shorter one. Only a head hash recorded outside the
application reveals either.

## Background work

Import, verification and chain verification run on a `QThreadPool` through
`desktop/workers/task.py` with progress and cancellation. Closing the window
cancels and waits for running tasks.

## Logging

`<data_dir>/logs/netforensics.log.jsonl`, rotating (5 × 5 MB), one JSON
object per line with UTC timestamps. Context is passed via `extra=` with
identifiers only — never payloads or credentials.

## Planned: external tools

TShark and Zeek are external processes invoked with argument arrays (never
`shell=True`), timeouts and isolated temp directories. On Windows, Zeek runs
inside WSL2 because native Windows support is experimental.
