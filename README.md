<div align="center">

# 🔍 NetForensics

### Offline network forensics, where every answer points back to its evidence.

Open a capture. See what happened. Know **how sure** you can be.

[![tests](https://github.com/flavius-dev/NetForensics/actions/workflows/ci.yml/badge.svg)](https://github.com/flavius-dev/NetForensics/actions/workflows/ci.yml)
![Status](https://img.shields.io/badge/status-pre--alpha-orange)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Qt](https://img.shields.io/badge/GUI-PySide6-41CD52?logo=qt&logoColor=white)
![TShark](https://img.shields.io/badge/engine-TShark-1679A7?logo=wireshark&logoColor=white)
![Zeek](https://img.shields.io/badge/engine-Zeek-777BB4)
![Offline](https://img.shields.io/badge/network_calls-none-2ea44f)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

<img src="docs/images/timeline.png" alt="Correlated timeline showing TShark and Zeek results side by side" width="900">

<sub>Synthetic demo traffic using documentation address ranges. No real network data.</sub>

</div>

---

## Why NetForensics?

TShark tells you what is in each **frame**. Zeek tells you what each
**connection** did. Zeek records carry no frame number, so joining the two means
inferring it, and usually you do that in your head.

NetForensics does it in the open: both engines feed one timeline, and every link
between them is **labelled with how it was established**. When several matches are
possible they are kept, never silently picked from.

| Link | What it takes |
|---|---|
| 🟢 **exact** | Same endpoints, same protocol values (DNS ID and name, HTTP method and URI, TLS server name), same microsecond, one candidate |
| 🔵 **strong** | One candidate, and the frame falls inside the connection's lifetime |
| 🟡 **probabilistic** | Several candidates, or only close in time |

## ✨ What works today

- 🗂️ **Case management** with evidence referenced in place, never copied or modified
- 🔐 **SHA-256** at import, verified again before and after every analysis
- 📜 **Hash-chained audit log**: tamper-evident
- 📦 **Packet Explorer** built on TShark, with frame numbers, protocol layers and filters
- 🔎 **DNS, HTTP and TLS views** with search and summaries
- 🌐 **Connections** and DNS / HTTP / TLS records from Zeek
- 🚩 **Five detection rules** (retries, port scans, unusual DNS, periodic connections, volume), each with its reason, limitations and evidence
- 🧵 **Correlated timeline** with filters by time, address, protocol and type
- 🔗 **Jumps between views**: from a finding or record to its connections and frames, and back
- 📄 **Reports** in HTML, JSON and PDF, with an evidence manifest and integrity check
- 🙈 **Secret masking**: URL parameter values are hidden before anything is stored
- ⏱️ **Responsive UI**: analysis runs in the background and can be cancelled
- 📈 **Activity chart** of the capture, with the findings marked where they happened
- 🌓 **Dark and light themes**, and a Settings screen with tool tests and thresholds

<div align="center">
<img src="docs/images/dashboard.png" alt="Dashboard with counts and a chart of packets over time with findings marked" width="440">
<img src="docs/images/connections.png" alt="Zeek connections view with protocol details" width="440">
<img src="docs/images/findings.png" alt="Detection finding with its reason, limitations and supporting records" width="440">
<img src="docs/images/dns.png" alt="DNS view with capture summaries and search" width="440">
<img src="docs/images/reports.png" alt="Reports view with evidence, formats and the analyst's statement" width="440">
</div>

## ⚙️ How it works

```mermaid
flowchart LR
    P[("PCAP / PCAPNG")] --> H["SHA-256<br/>verify"]
    H --> T["TShark<br/>frames and events"]
    H --> Z["Zeek<br/>connections and records"]
    T --> C{"Correlation<br/>exact · strong · probabilistic"}
    Z --> C
    C --> R["Detection rules<br/>indicators, not verdicts"]
    R --> DB[("SQLite<br/>metadata only")]
    DB --> UI["Findings · Timeline · Packets · Connections"]
    DB --> REP["Reports<br/>HTML · JSON · PDF"]
```

The engine has no GUI dependency, and no packet payload is written to the
database. Details: [Architecture](docs/ARCHITECTURE.md).

## 🧠 Design decisions

| Decision | Why |
|---|---|
| Evidence stays where it is and is only read | No second copy of sensitive data; SHA-256 before and after each analysis shows the file did not change |
| Links between TShark and Zeek carry a level | Zeek records have no frame number, so a match is an inference and is shown as one |
| Findings are indicators with their reason and limits | A pattern can have a legitimate cause; the analyst decides |
| No packet payload in the database, URL parameter values masked | A case database should not become a second store of secrets |
| Audit log as a hash chain | Changes to past entries can be noticed. It is tamper-evident, not tamper-proof |
| TShark and Zeek are separate programs | Argument lists and no shell, time limits, a temporary folder per run |
| Nothing leaves the computer | No telemetry, uploads or lookups |

## 📊 Measured

200,000 synthetic packets on an i7-8750H laptop with 16 GB RAM:

| Step | Result |
|---|---|
| Both analyses + correlation | 63 s |
| Open or filter a 100,001-row timeline | ~0.3 s |
| Database size / peak application memory | 208 MB / 270 MB |
| HTML, JSON and PDF report | ~10 s |

## 🚀 Quick start (Windows 11)

The portable archive needs no Python: unpack it and run `NetForensics.exe`. To
run from source instead:

**Requirements:** Python 3.11+, Wireshark (for TShark), and Zeek inside WSL2.
See the [installation guide](docs/INSTALLATION.md).

From the cloned repository folder:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_dev.ps1 -DataDir "D:\NetForensicsData"
.\.venv\Scripts\python.exe -m netforensics
```

**Try it:** create the demo capture with
`.\.venv\Scripts\python.exe scripts\make_demo.py demo.pcap` and follow the
[user guide](docs/USER_GUIDE.md).

## 🗺️ Roadmap

- [x] Foundation: settings, logging, database, desktop shell
- [x] Cases, evidence integrity, audit log
- [x] TShark analysis
- [x] Zeek analysis
- [x] Correlation and timeline
- [x] Detection rules NET-001 … NET-005
- [x] Dedicated DNS, HTTP and TLS views, packet and connection filters
- [x] Navigation between findings, records and packets
- [x] HTML, JSON and PDF reports
- [x] Portable Windows package, v0.1.0
- [x] Settings screen, icon, new design with dark and light themes, v0.2.0

## ⚠️ Limits

- Detection thresholds are **not validated**. The first real capture already
  showed a false alarm, fixed in v0.2.1.
- Tried on nine public captures: the port scans were found, and two of three normal
  DNS captures raised a false alarm ([evaluation](docs/EVALUATION.md)).
- Tested on one Windows 11 computer. Linux is untested and has no package.
- Automated runs on GitHub use TShark; the tests that need Zeek run only locally.
- The database and reports are not encrypted, and the program is not signed.
- Large captures are slow and need disk space (see the figures above).
- More in the [roadmap](docs/ROADMAP.md).

## 🧭 Principles

- Every finding must be explainable, traceable, reproducible and linked to its source evidence.
- Suspicious patterns are **indicators**, never confirmed malicious activity.
- Offline by default: no cloud, no telemetry, no uploads.
- Defensive analysis of authorized evidence only. No live capture or offensive features.

> [!IMPORTANT]
> NetForensics is pre-alpha. It is **not** a certified forensic tool and makes no
> claim of legal admissibility. Detection thresholds are
> unvalidated heuristics.

## 📚 Documentation

[User guide](docs/USER_GUIDE.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Detection rules](docs/DETECTION_RULES.md) ·
[Evaluation](docs/EVALUATION.md) ·
[Roadmap](docs/ROADMAP.md) ·
[Installation](docs/INSTALLATION.md) ·
[Development](docs/DEVELOPMENT.md) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

## 📄 License

[Apache License 2.0](LICENSE). TShark and Zeek are separate programs, not bundled;
their own licenses apply.
