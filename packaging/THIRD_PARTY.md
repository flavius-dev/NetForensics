# Third-party software in this package

NetForensics itself is licensed under Apache-2.0 (`LICENSE`).

| Component | License | Text |
|---|---|---|
| Qt 6, PySide6-Essentials and shiboken6 | LGPL-3.0 (used under this option) | `licenses/lgpl-3.0.txt`, `licenses/gpl-3.0.txt` |
| Components inside Qt and PySide6 | various | inventory in `licenses/*.spdx.json` |
| Python and its libraries, including OpenSSL, libffi and SQLite | PSF license and others | `licenses/python.txt` |
| PyInstaller bootloader | GPL-2.0 with an exception for packaged programs | `licenses/pyinstaller.txt` |
| Microsoft Visual C++ runtime | Microsoft redistributable terms | — |

## Qt and the LGPL

The Qt and PySide6 libraries are unmodified and are separate files under
`_internal/PySide6` and `_internal/shiboken6`. You may replace them with your
own build of the same version. Their source code is available from
<https://download.qt.io/official_releases/qt/> and
<https://download.qt.io/official_releases/QtForPython/>.

## Not included

TShark (Wireshark, GPL-2.0) and Zeek (BSD) are installed separately and run as
external programs.
