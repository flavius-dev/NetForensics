# Roadmap and status

Last updated: 2026-12-16

| Phase | Scope | Status |
|---|---|---|
| 0 | Repository and environment inspection | Done |
| 1 | Project foundation: structure, settings, logging, SQLite schema, main window, dashboard | **Done** (verified on Windows 11: 36/36 tests, app starts) |
| 2 | Cases, evidence import, SHA-256, integrity verification, audit log | **Done** (awaiting owner review) |
| 3 | TShark integration, background processing, packet references | Next |
| 4 | Zeek integration (WSL2 on Windows), log parsing, normalization | Planned |
| 5 | Unified events, correlation, timeline, provenance | Planned |
| 6 | Detection engine, NET-001 … NET-005 with positive/negative tests | Planned |
| 7 | Analysis UI: packets, connections, DNS, HTTP, TLS, timeline, findings | Planned |
| 8 | Reports: HTML, JSON, PDF, evidence manifest | Planned |
| 9 | Quality, security review, packaging, v0.1.0 release | Planned |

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

## Fixed after Phase 1

- Windows dark mode no longer leaks into Fusion widgets (explicit light `QPalette`).
- The main window is sized and centered within `QScreen.availableGeometry()`, so the
  status bar stays visible at high DPI scaling (checked at 125 % and about 188 %).

## Known limitations / open items

- Dashboard counts run on the GUI thread; move to a worker before Phase 3 stores large captures.
- No Settings UI yet (edit `settings.json` or use env vars); not assigned to a phase.
- Only capture headers are validated at import; record-level damage is left to Phase 3.
- Moved or renamed originals cannot be relinked.
- The active case is not remembered between application starts.
- Case operations and list refreshes run on the GUI thread (small queries).
- Environment for later phases: Wireshark/TShark (Phase 3) and a WSL2 distribution with Zeek (Phase 4) are not installed yet.
