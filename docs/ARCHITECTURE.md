# Architecture

Status: describes what is implemented.

## Layers

```
desktop/  (PySide6 UI)          -> depends on app, storage (read models)
app/      (entry, bootstrap)    -> composition root, builds AppContext
config/   (settings)            -> no Qt, no DB
storage/  (SQLite, migrations,  -> no Qt
           repositories)
core/     (forensic engine)     -> cases, evidence, audit, engines (TShark, Zeek),
                                    analysis, correlation, timeline, detection,
                                    navigation, recovery; no Qt
reporting/                      reports: collect, JSON, HTML, manifest (no Qt); PDF in desktop/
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
| `tshark_path` | `NETFORENSICS_TSHARK_PATH` | searched on PATH, then Program Files |
| `zeek_path` | `NETFORENSICS_ZEEK_PATH` | `/opt/zeek/bin/zeek` (Linux path) |
| `zeek_distro` | `NETFORENSICS_ZEEK_DISTRO` | the default WSL distribution |
| settings file location | `NETFORENSICS_CONFIG_DIR` | `%APPDATA%\NetForensics\settings.json` |

`theme` (`dark` or `light`, default `dark`) exists only in the file. Colours are in
`desktop/theme.py`; custom-painted widgets (`desktop/widgets/`) read the palette.
Reports keep their own light style for printing.

The Settings screen writes the file through `config/editor.py`, which applies the
start-up validation, keeps unknown keys, leaves environment-provided settings alone
and replaces the file atomically. Services read settings at start-up only.

## Database

SQLite, one file: `<data_dir>/netforensics.db`.

- Connections: autocommit + explicit `BEGIN IMMEDIATE` transactions,
  `foreign_keys=ON`, `journal_mode=WAL`, `synchronous=NORMAL`.
- One connection per thread; background workers open their own.
- Migrations: `storage/migrations/NNNN_name.sql`, applied in order, each in a
  transaction together with `PRAGMA user_version`. A database newer than the
  application is refused.

### Schema (migration 0001; 0002 adds indexes, 0003 adds `correlations`, 0004 extends findings, 0005 adds frame layers)

| Table | Purpose |
|---|---|
| `cases` | Investigation container |
| `evidence` | Evidence metadata: original path, size, format, SHA-256 at import, verification status |
| `analysis_runs` | One analysis of one evidence file: config, tool versions, hash before/after |
| `packets` | TShark metadata per frame (no payloads) |
| `connections` | Zeek/derived connections |
| `events` | Unified normalized event model, with `correlation_method` (`none`/`exact`/`strong`/`probabilistic`) and optional frame reference |
| `detection_runs` | Last detection pass per evidence: runs examined and thresholds used |
| `correlations` | Inferred link from a TShark event to a Zeek record or connection: method, criteria, time difference, number of candidates |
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
`evidence.imported`, `evidence.verified`, `analysis.started`,
`analysis.completed`, `analysis.failed`, `analysis.cancelled`,
`analysis.interrupted`, `correlation.completed`, `detection.completed`,
`report.generated`. Rejected imports are not recorded.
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

## TShark analysis

`core/analysis.py` hashes the file, runs `tshark -r <file> -n -T ek` with the
fields listed in `core/engines/tshark_parser.py`, stores batches of 2,000
packets, then hashes again. The process gets a temporary `WIRESHARK_CONFIG_DIR`
under `<data_dir>/temp`, is killed on cancellation or after 120 s without
output, and its path and version are stored with the run (5.x is tested, older
than 4.0 is refused).

| Run status | Meaning | Stored results |
|---|---|---|
| `completed` | TShark succeeded and both hashes match the import hash | all |
| `failed` | tool, parse or integrity error | partial, shown as incomplete |
| `cancelled` | stopped by the user | removed |
| `running` | in progress, or the application stopped abnormally | partial |

- `packets`: one row per frame. Addresses and ports are those of the innermost
  layer actually carried by the frame, never of a packet quoted by ICMP.
- `events`: `dns_query`, `dns_response`, `http_request`, `http_response`,
  `tls_client_hello`, `tls_server_hello`, `icmp`, each with its frame number,
  `source_engine = tshark` and `correlation_method = none`.
- Progress during extraction is an estimate from frame lengths.
- Retransmitted TCP segments are normally not dissected again by TShark, so
  they produce packets but no protocol events.
- Dashboard counts use only the latest completed run of each engine for each
  evidence item. Packets and DNS queries come from TShark, connections from Zeek.

## Zeek analysis

One button runs TShark and then Zeek as **separate runs**, so a failure of one
does not invalidate the other; a missing engine is reported and skipped. Zeek
runs as `zeek -C -D -r <capture> LogAscii::use_json=T` (through
`wsl.exe --exec` on Windows; no shell), with the capture path translated by
`wslpath`. `-C` ignores checksums, so packets that really are corrupt are
processed too. `-D` keeps connection IDs the same across runs. Stopping
`wsl.exe` stops Zeek. The time limit is 600 s plus 2 s per MB.

- `conn.log` becomes `connections`; `dns`, `http`, `ssl`, `x509`, `files` and
  `notice` logs become events `dns_transaction`, `http_transaction`,
  `tls_session`, `certificate`, `file_transfer`, `zeek_notice`, linked to their
  connection through Zeek's UID.
- Zeek records have no frame number; links to frames are inferred (below).
  `events.correlation_method` is unused and stays `none`.
- Only listed fields are imported; user names, passwords, authorization data
  and cookies are never read. ICMP type/code are not stored as ports.
- Default Zeek scripts only: no site policy, so `notice` and `x509` records
  appear only when those scripts produce them.
- Zeek reports no progress; the progress bar moves in steps.

## Correlation

`core/correlation.py` runs after both analyses, on the latest **completed** run of
each engine; with only one there is nothing to correlate. Matching
(`core/matching.py`) is pure logic. It never changes run results: links are
separate rows that are replaced each time. Endpoints (both addresses and ports,
either direction) must be equal for any link.

| Method | Meaning |
|---|---|
| `exact` | Record pair: DNS ID and name, HTTP method and URI, or TLS server name equal on both sides, same microsecond (±1 for rounding), one candidate |
| `strong` | One candidate, and the frame lies within the connection's time span (record pairs: no contradicting value) |
| `probabilistic` | Several candidates, all kept, or a match only within 1 s |
| none | No row |

A record with a partner at the same microsecond ignores partners further away,
so a DNS response is linked to its connection but not to the transaction record,
which starts at the query. Records within 1 s take precedence over older records
that only share a long connection. At most 20 candidates per event are stored;
the stored count is the real one.

## Timeline

`core/timeline.py` lists the events of both completed runs plus Zeek's
connections, ordered by time (UTC). A Zeek record linked `exact` or `strong` is
not listed again: the TShark row is marked `TShark + Zeek`. Probabilistic pairs
remain separate rows. Connections are always their own rows. A TCP connection in
state `S0`, `REJ`, `RSTOS0` or `SH` is shown as `connection_failure`, which is
derived from Zeek's state, not observed as such. The `Link` column is the best
method linking the row to anything, including a connection.

## Detection

`core/detection/rules.py` holds the rules as pure functions over connection and
DNS records; `service.py` feeds them from the latest completed runs and stores
the findings. Thresholds are in `config/detection.py`. A finding refers to the
run it was derived from, so findings of superseded runs are not shown. Details:
[DETECTION_RULES.md](DETECTION_RULES.md).

## Analysis views

`core/filters.py` validates what the analyst types; repositories turn it into
parameterized conditions. `core/protocols.py` builds the DNS, HTTP and TLS rows
with the timeline's merge rule; where both engines report a field, the frame's
value wins. A TLS session shows the first certificate of its chain, matched by
fingerprint. Summaries cover the whole capture and use one engine each (Zeek,
else TShark), so nothing is counted twice; filters do not change them.

## Navigation between views

`core/navigation.py` turns a selected record into targets (view, label and a
record restriction); it has no Qt dependency. Views show the targets as buttons
and the main window switches to the view. A restriction is an ordinary filter, so
paging keeps working, and the analyst can clear it. Links come from stored
evidence and correlations. Where none exists (connection to packets, packet to
connection-based findings), records are matched by endpoints and time and the
view says so. Only completed runs are linked.

## Reports

`reporting/service.py` verifies the originals, then reads everything from one
database snapshot. The report has a `content` part, which depends only on stored
results and the integrity check, and a `generation` part (time, version, audit
chain state, the analyst's statement). `content_sha256` is the SHA-256 of
`json.dumps(content, sort_keys=True, separators=(",", ":"))`; the JSON writer
produces exactly that while streaming the timeline.

Files are written to a hidden folder under `<data_dir>/reports/<case_id>/` that
is renamed when complete. `manifest.json` lists evidence and file hashes, and the
audit entry `report.generated` records the hash of the manifest. Captured text is
escaped, control and direction-changing characters are shown as codes, and the
page forbids scripts and external resources. Only file names appear, not local
folders.

PDF needs Qt, so the report service takes a renderer. `desktop/pdf_process.py`
starts the application again with `--render-pdf`, and that child lays out the
HTML page (`desktop/pdf_report.py`). Layout holds the interpreter lock for
seconds, so in a separate process it neither freezes the window nor resists
cancellation. Text may wrap anywhere, so long unbroken values stay on the page.

## Start-up

`app/main.py` takes a lock on the data folder before opening the database. Then
`core/recovery.py` marks analyses left `running` as failed (with an audit entry)
and removes leftover `tshark-*`, `zeek-*`, `report-*` and `.partial-*` folders.
