# Roadmap and status

Last updated: 2026-12-16

| Phase | Scope | Status |
|---|---|---|
| 0 | Repository and environment inspection | Done |
| 1 | Project foundation: structure, settings, logging, SQLite schema, main window, dashboard | **Done** (verified on Windows 11: 36/36 tests, app starts) |
| 2 | Cases, evidence import, SHA-256, integrity verification, audit log | **Done** (awaiting owner review) |
| 3 | TShark integration, background processing, packet references | **Done** (awaiting owner review) |
| 4 | Zeek integration (WSL2 on Windows), log parsing, normalization | **Done** (awaiting owner review) |
| 5 | Unified events, correlation, timeline, provenance | **Done** (awaiting owner review) |
| 6 | Detection engine, NET-001 … NET-005 with positive/negative tests | **Done** (awaiting owner review) |
| 7 | Analysis UI: packets, connections, DNS, HTTP, TLS, timeline, findings | **Done** (awaiting owner review) |
| 8 | Reports: HTML, JSON, PDF, evidence manifest | **Done** (awaiting owner review) |
| 9 | Quality, security review, packaging, v0.1.0 release | **Done** (v0.1.0 tagged and released) |

## Phase 1 — delivered

- `src/` package layout, `pyproject.toml`, editable install, dev extras.
- Settings with validation and env-var overrides (`ConfigError` on bad input).
- JSON-lines rotating logs.
- SQLite layer: explicit transactions, WAL, foreign keys, numbered migrations.
- Schema v1 with all 9 initial tables, indexes, constraints, append-only audit log.
- PySide6 main window with 13 sections; Dashboard reads real counts;
  other sections are clearly marked "Planned".
- 36 automated tests (config, database, logging, GUI smoke).

## Phase 2 — delivered

- Cases: create, edit, close, archive, reopen; active case. No deletion.
- Evidence: PCAP/PCAPNG header validation, streaming SHA-256, import, integrity
  verification; originals referenced in place.
- Hash-chained audit log with chain verification and viewer.
- Background tasks with progress and cancellation.

## Phase 3 — delivered

- TShark detection, version check and safe, cancellable execution.
- Packet metadata and DNS/HTTP/TLS/ICMP events with frame references.
- Secret masking before storage; hash verification before and after.
- Run history, basic paged Packet Explorer, dashboard counts on a worker.

Measured on the development machine with 500,000 synthetic packets (52 MB):
147 s, database 275 MB, TShark peak memory 690 MB, application 97 MB. TShark
alone needed 13.7 s per 100,000 packets, parsing 3.4 s.

## Phase 4 — delivered

- Zeek through WSL2 (or natively on Linux), cancellable, as its own run.
- Connections and DNS/HTTP/TLS/certificate/file/notice records, field allowlist.
- Network Connections view; migration 0002 (indexes).

Measured with 200,000 synthetic packets (20,001 connections): TShark about
53 s, Zeek about 19 s, longest GUI stall 81 ms, cancellation 1.4 s.

## Phase 5 — delivered

- DNS transaction IDs kept from both engines. Analyses made before this phase
  must be run again to be correlated at the `exact` level.
- Correlation of the latest complete TShark and Zeek runs (`exact`, `strong`,
  `probabilistic`), stored in `correlations` (migration 0003), audited.
- Timeline view: paged, filters by time, addresses, protocol and type; linked
  frames, records and connections shown for the selected row.

Measured with 200,000 synthetic packets: analysis and correlation 63 s, of which
correlation about 9 s; database 208 MB; application peak 270 MB; opening the
timeline (100,001 rows) or filtering it about 0.3 s, a page far down 0.7 s.

## Phase 6 — delivered

- Rules NET-001 … NET-005 with configurable thresholds, explanation, limitations
  and links to evidence ([DETECTION_RULES.md](DETECTION_RULES.md)).
- Detection after each analysis and on demand (migration 0004).
- Detection Findings view; findings and a severity filter on the timeline;
  dashboard counts.

Measured with 200,380 synthetic packets (20,216 connections): detection 0.6 s;
analysis, correlation and detection together 62 s.

## Phase 7, part 1 — delivered

- DNS, HTTP and TLS analysis views with search, filters and capture summaries.
- Filters in Packet Explorer and Network Connections; their queries run off the
  GUI thread.
- Protocol layers of each frame, and certificate details on TLS sessions
  (migration 0005). Analyses made earlier must be run again to have them.

Measured with 201,000 synthetic packets: protocol views open in 0.2–0.4 s,
filtered packet lists in about 0.2 s.

## Phase 7, part 2 — delivered

- Jumps between views: finding to its connections or frames; DNS, HTTP, TLS and
  Timeline rows to their connection and frames; connection to its packets;
  packet to the findings that include it.
- A jump restricts the target view to the linked records, says how they were
  matched and offers "Show all".

Measured with 201,200 synthetic packets: full analysis 64 s; jumps 0.1–0.3 s,
0.5 s when a connection has 40,000 packets.

## Phase 8, part 1 — delivered

- Report engine (no Qt): canonical JSON with the whole timeline, self-contained
  HTML with a preview of it, and a manifest with the SHA-256 of each file.
- Originals are re-hashed when a report is made; missing analyses, outdated
  detection and truncated lists are stated under limitations.

Measured with 201,200 synthetic packets: JSON and HTML in 8 s (JSON 28 MB,
HTML 82 KB); peak memory did not rise above that of the analysis.

## Phase 8, part 2 — delivered

- Reports view: choose evidence and formats, add an analyst's statement, follow
  progress, cancel, open the folder.
- PDF (A4 landscape) from the same page as the HTML, with page numbers and the
  content hash on every page.

Measured with 201,200 synthetic packets: all three formats in under 10 s, with
the window pausing at most 0.4 s. A report listing 100 findings with 50 records
each takes 6.5 s to lay out as PDF and pauses the window for about 4 s.

## Phase 9, part 1 — delivered (security and robustness)

- Reports no longer carry local folder names inside tool error messages.
- Tooltips no longer interpret captured names as markup.
- One instance per data folder; at start, interrupted analyses are marked failed
  and leftover working folders are removed.
- Tests with damaged traffic through TShark and Zeek, and an upgrade from an
  older database schema. `pip-audit`: no known vulnerabilities.

## Phase 9, part 2 — delivered (performance, demo, documentation)

- PDF layout runs in a child process. With 100 findings of 50 records the window
  now pauses 6 ms instead of 4.2 s, and the report can be cancelled.
- A generated demo capture (`scripts/make_demo.py`) and a user guide.
- Documentation and screenshots brought up to date.

## Phase 9, part 3 — delivered (packaging)

- Portable Windows archive built by `packaging/build_release.py` with PyInstaller:
  41 MB, 104 MB unpacked, with licence texts, documentation and the demo capture.
- Checked from the packaged build on the development computer: database set-up,
  TShark and Zeek analysis, detection and all three report formats.
- Not checked: another computer. The program is not signed.

## v0.2.0

- **Part 1, done:** Settings screen (tool paths with a version test, WSL distribution,
  data folder, log level, detection thresholds); original application icon for the
  window, taskbar and executable (`scripts/make_icon.py`).
- **Part 2, done:** dark theme (default) and light theme, chosen in Settings; sidebar
  with drawn icons grouped by stage; dashboard chart of packets over time with the
  findings marked (click opens one); badges for severity, link certainty and
  integrity; empty states that say what to do next.
- **Part 3, done:** a code quality scan went from 91 to 95 out of 100 after turning
  the icon drawing into a table and splitting two long constructors; new screenshots,
  version 0.2.0 and its portable archive. Left as they are: four seven-parameter
  functions, the size of `core/analysis.py`, the progress `print` of the PDF child
  process, and a false "undeclared import" for `make_demo` in the build script.
- Released on GitHub by the owner: tag `v0.2.0`.

## v0.2.1

- First check on a real capture (19,088 packets): NET-003 fired on ordinary browsing.
  Version 2 of the rule counts lookups instead of queries; on that capture the owner
  then got no finding. One capture does not validate the thresholds.
- The label of a finding spanning the whole dashboard chart is no longer cut off.
- Released on GitHub by the owner: tag `v0.2.1`.

## After v0.2.1

- GitHub Actions workflow (`.github/workflows/ci.yml`): ruff and pytest on Windows with
  Python 3.11 and 3.13 and the current Wireshark; Zeek tests skip there.
- README: design decisions and limits.
- Evaluation on nine public captures: see [EVALUATION.md](EVALUATION.md). NET-002 fired
  on all three port scans; NET-003 fired on two of three normal DNS captures.
- Fixed: a Zeek timestamp with more than nine decimals failed the whole Zeek analysis
  (found by the evaluation on a capture whose times start near 1970).

## v0.2.2

- The Zeek timestamp fix above. Detection rules are unchanged.
- Released on GitHub by the owner: tag `v0.2.2`.

## Fixed after Phase 1

- Windows dark mode no longer leaks into Fusion widgets (explicit light `QPalette`).
- The main window is sized and centered within `QScreen.availableGeometry()`, so the
  status bar stays visible at high DPI scaling (checked at 125 % and about 188 %).

## Known limitations / open items

- Only capture headers are validated at import; record-level damage appears as a failed analysis.
- Analysis is slow and storage heavy for large captures (see Phase 3 measurements).
- The partial rows of an interrupted analysis stay in the database.
- Packet Explorer filters do not search the Info text.
- Jumps lead only to completed analyses. A connection's packets are matched by
  endpoints and time, and are marked ambiguous when connections overlap.
- A jump carries at most 500 linked records or frames.
- A finding based on connections reaches its frames through those connections.
- Certificates are listed on their own rows too, without addresses, so an IP
  filter hides them.
- Moved or renamed originals cannot be relinked.
- Reports are not signed; the manifest and audit log only make changes
  detectable.
- The active case is not remembered between application starts.
- Case operations and list refreshes run on the GUI thread (small queries).
- Correlation loads all events and connections of both runs into memory.
- Record links exist for DNS, HTTP requests and TLS ClientHello only; other
  events are linked to their connection alone.
- The timeline is exported only as part of the JSON report.
- Detection thresholds are not validated on real traffic.
- Findings cannot be dismissed, annotated or whitelisted.
- The findings list shows at most 1,000 entries.
- Zeek connections are loaded with an in-memory UID map; memory grows with the
  number of connections.
