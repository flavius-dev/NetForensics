# Installation

NetForensics runs from the portable Windows archive or from source.

## Requirements

| Component | Version | Used for |
|---|---|---|
| Windows 11 (64-bit) | — | The tested platform; Linux is untested |
| Python | 3.11+ (developed on 3.13) | Running from source |
| PySide6-Essentials | 6.8+ (installed automatically) | User interface and PDF |
| Wireshark / TShark | 5.x tested; 4.x accepted but untested | Packet analysis |
| WSL2 + Linux distribution + Zeek | Zeek 9.x tested on Ubuntu 24.04; 6.0 or newer accepted | Connections and records (optional) |

TShark and Zeek are **external** dependencies and are not bundled.
Npcap is **not** required: NetForensics analyzes files, it does not capture traffic.

## Portable archive (Windows)

1. Compare the archive with its published checksum:
   `Get-FileHash .\NetForensics-0.2.2-windows-x64.zip -Algorithm SHA256`
2. Unpack it to a folder you can write to and run `NetForensics.exe`.

The program is not signed, so Windows SmartScreen warns on first start. Python
is not needed; Wireshark and, optionally, Zeek still are. Without
`settings.json`, data goes to `%LOCALAPPDATA%\NetForensics`.

## From source (Windows)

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
- Data (database, logs, temp, reports): the configured `data_dir`

The **Settings** screen in the application edits this file. Example `settings.json`:

```json
{ "data_dir": "D:\\NetForensicsData", "log_level": "INFO" }
```

TShark is found on `PATH` or in `Program Files\Wireshark`. To use another copy,
set `"tshark_path"` to the absolute path of the executable.

## Zeek on Windows (WSL2)

In PowerShell (add `--location` to choose the drive):

```powershell
wsl --install -d Ubuntu-24.04 --location D:\WSL\Ubuntu-24.04
```

Then, inside Ubuntu, following the
[Zeek installation guide](https://docs.zeek.org/en/current/install.html):

```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update
sudo apt install zeek-9.0
```

NetForensics uses the default WSL distribution and `/opt/zeek/bin/zeek`.
Change them with `"zeek_distro"` and `"zeek_path"`.

Detection thresholds can be changed with `"detection"`; see
[DETECTION_RULES.md](DETECTION_RULES.md).

## Troubleshooting

| Message | What to check |
|---|---|
| TShark was not found | Install Wireshark, or set `tshark_path` |
| WSL is not installed / Zeek cannot be run | `wsl -l -v`, then `wsl -d Ubuntu-24.04 /opt/zeek/bin/zeek --version` |
| NetForensics is already running with this data folder | Close the other window |
| Database schema version is newer | Use the newer application that wrote it |

Back up `netforensics.db` before moving to a new version: the database is
upgraded in place and older versions then refuse it.
