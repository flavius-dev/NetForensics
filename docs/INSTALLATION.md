# Installation

NetForensics is pre-alpha. Only a development installation exists.

## Requirements

| Component | Version | Needed from |
|---|---|---|
| Windows 11 (64-bit) or Linux | — | Phase 1 |
| Python | 3.11+ (developed on 3.13) | Phase 1 |
| PySide6-Essentials | 6.8+ (installed automatically) | Phase 1 |
| Wireshark / TShark | 5.x tested; 4.x accepted but untested | Phase 3 |
| WSL2 + Linux distribution + Zeek | to be pinned in Phase 4 | Phase 4 |

TShark and Zeek are **external** dependencies and are not bundled.
Npcap is **not** required: NetForensics analyzes files, it does not capture traffic.

## Windows development setup

Use a normal (non-administrator) PowerShell:

```powershell
cd D:\Programs\NetForensics
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup_dev.ps1 -DataDir "D:\NetForensicsData"
```

The script creates `.venv`, installs the project into it, writes
`%APPDATA%\NetForensics\settings.json` only if it does not exist, and runs the tests.
`-ExecutionPolicy Bypass` applies to that single process only.

Start the application:

```powershell
.\.venv\Scripts\python.exe -m netforensics
```

## Data locations

- Settings: `%APPDATA%\NetForensics\settings.json`
- Data (database, logs, temp, cases): the configured `data_dir`

Example `settings.json`:

```json
{ "data_dir": "D:\\NetForensicsData", "log_level": "INFO" }
```

TShark is found on `PATH` or in `Program Files\Wireshark`. To use another copy,
set `"tshark_path"` to the absolute path of the executable.
