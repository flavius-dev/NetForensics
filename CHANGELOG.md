# Changelog

All notable changes are documented here. Format based on Keep a Changelog;
versions follow Semantic Versioning.

## [Unreleased]

## [0.2.2] - 2026-12-17

### Fixed
- A Zeek timestamp with more than nine decimals, or written with an exponent,
  failed the whole Zeek analysis. Such times occur in captures whose clock
  starts near 1970.

### Added
- Evaluation of the detection rules on public captures (`docs/EVALUATION.md`).

## [0.2.1] - 2026-12-16

### Changed
- NET-003 version 2: the query rate counts lookups, so the address and HTTPS
  queries a browser sends together count once, and multicast `.local` names are
  not counted. Run detection again to update findings made by version 1.

### Fixed
- The label of a finding spanning the whole dashboard chart was cut off.

## [0.2.0] - 2026-12-16

### Added
- Settings screen: tool paths with a version test, WSL distribution, data folder,
  log level, detection thresholds and appearance.
- Application icon for the window, taskbar and executable.
- Dashboard chart of packets over time with the findings marked on it.
- Badges for severity, link certainty and integrity; empty tables and the empty
  dashboard say what to do next.

### Changed
- New look: a dark theme (default) and a light theme, and a sidebar with icons
  grouped by stage.
- Long record details scroll instead of squeezing the table above them.
- The last table column is no longer cut off; the table scrolls instead.

## [0.1.0] - 2026-12-16

### Added
- Report engine: JSON and HTML reports with an evidence manifest and integrity
  verification (Phase 8, part 1).
- Reports view and PDF reports (Phase 8, part 2).
- Single instance per data folder and clean-up after an interrupted session.
- Demo capture generator and user guide.
- Navigation between findings, records, connections and packets (Phase 7,
  part 2).
- Project foundation (Phase 1): `src/` layout, `pyproject.toml`, dev setup script.
- Settings loader with validation and environment overrides.
- Rotating JSON-lines logging.
- SQLite storage layer with explicit transactions, WAL and numbered migrations.
- Schema v1: cases, evidence, analysis_runs, packets, connections, events,
  findings, finding_evidence, append-only audit_log.
- PySide6 main window with 13 navigation sections and a live Dashboard.
- Automated tests for configuration, database, logging and GUI startup.
- Case management (create, edit, close, archive, reopen).
- PCAP/PCAPNG import with header validation and SHA-256, and integrity
  verification of the original files.
- Hash-chained audit log with chain verification.
- Cases, Evidence Manager and Audit Log views; cancellable background tasks.
- TShark analysis: packet and protocol metadata, run history, secret masking,
  basic Packet Explorer; dashboard counts moved off the GUI thread.
- Zeek analysis through WSL2: connections and protocol records, separate run
  history, Network Connections view.
- DNS, HTTP and TLS analysis views; packet and connection filters; frame
  protocol layers and certificate details.
- Detection rules NET-001 … NET-005 with configurable thresholds, a Detection
  Findings view and findings on the timeline.
- Correlation of TShark and Zeek results with stated confidence, and a filterable
  Timeline view. Analyses made earlier must be run again to carry DNS IDs.

### Fixed
- PDF generation no longer freezes the window and can be cancelled.
- Local folder names could reach a report through tool error messages.
- A navigation tooltip could render markup found in captured names.
- Windows dark mode no longer affects widget colors (explicit light palette).
- The main window fits and is centered within the available screen area.
