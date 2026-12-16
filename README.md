# NetForensics

NetForensics is an open-source desktop workstation for **offline** analysis of
network captures (PCAP/PCAPNG). Its goal is to reconstruct what happened in a
capture — connections, DNS, HTTP, TLS, timelines and suspicious patterns — and
to link every finding to the evidence that supports it.

> **Project status: pre-alpha (Phase 5 of 9).** Cases can be managed, captures
> integrity-checked, analyzed with TShark (packets) and Zeek (connections), and
> browsed on a correlated timeline.
> **There is no detection or reporting yet.**
> See [docs/ROADMAP.md](docs/ROADMAP.md) for what is implemented and what is planned.

## Principles

- Every finding must be explainable, traceable, reproducible and linked to its source evidence.
- Original evidence is never modified; integrity is verified with SHA-256.
- Suspicious patterns are reported as indicators, never as confirmed malicious activity.
- Offline by default: no cloud processing, no telemetry, no uploads.
- Defensive analysis of authorized evidence only. No live capture or offensive features.

NetForensics is **not** a certified forensic tool and makes no claim of legal admissibility.

## Feature status

| Area | Status |
|---|---|
| Desktop shell (PySide6), navigation, dashboard | Implemented (Phase 1) |
| Settings, structured logging, SQLite schema + migrations | Implemented (Phase 1) |
| Cases, evidence import, SHA-256 verification, audit log | Implemented (Phase 2) |
| TShark packet and protocol metadata, basic packet list | Implemented (Phase 3) |
| Zeek log analysis (via WSL2 on Windows), basic connection list | Implemented (Phase 4) |
| Normalization, TShark/Zeek correlation, timeline | Implemented (Phase 5) |
| Detection rules NET-001 … NET-005 | Planned (Phase 6) |
| Analysis views (packets, DNS, HTTP, TLS, findings) | Planned (Phase 7) |
| HTML / JSON / PDF reports | Planned (Phase 8) |

## Quick start (Windows 11, development)

```powershell
cd D:\Programs\NetForensics
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_dev.ps1
.\.venv\Scripts\python.exe -m netforensics
```

Details: [docs/INSTALLATION.md](docs/INSTALLATION.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap and status](docs/ROADMAP.md)
- [Installation](docs/INSTALLATION.md)
- [Development](docs/DEVELOPMENT.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Apache License 2.0 (see [LICENSE](LICENSE)). External tools (TShark, Zeek) are
used as separate programs and are not bundled; their licenses apply to them.
