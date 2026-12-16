"""Build the portable Windows archive and its SHA-256 into ``dist/``.

Run from the repository root with the development environment:

    .\\.venv\\Scripts\\python.exe packaging\\build_release.py
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import zipfile
from importlib.metadata import distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging"

sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts"), str(ROOT / "tests")]

from make_demo import demo_capture  # noqa: E402

from netforensics import __version__  # noqa: E402

DOCS = (
    "INSTALLATION.md",
    "USER_GUIDE.md",
    "DETECTION_RULES.md",
    f"RELEASE_NOTES_v{__version__}.md",
)


def _installed_files(name: str, suffix: str) -> list[Path]:
    files = distribution(name).files or []
    return [Path(f.locate()) for f in files if f.name.endswith(suffix)]


def add_documents(folder: Path) -> None:
    """Everything that travels with the program."""
    shutil.copy(ROOT / "LICENSE", folder)
    shutil.copy(PACKAGING / "README.txt", folder)
    shutil.copy(PACKAGING / "THIRD_PARTY.md", folder)
    (folder / "demo.pcap").write_bytes(demo_capture())
    (folder / "docs").mkdir()
    for name in DOCS:
        shutil.copy(ROOT / "docs" / name, folder / "docs")

    licenses = folder / "licenses"
    shutil.copytree(PACKAGING / "licenses", licenses)
    shutil.copy(Path(sys.base_prefix) / "LICENSE.txt", licenses / "python.txt")
    [bootloader] = _installed_files("pyinstaller", "COPYING.txt")
    shutil.copy(bootloader, licenses / "pyinstaller.txt")
    for name in ("PySide6-Essentials", "shiboken6"):
        for inventory in _installed_files(name, ".spdx.json"):
            shutil.copy(inventory, licenses)


def zip_folder(folder: Path, archive: Path) -> str:
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                bundle.write(path, path.relative_to(folder.parent).as_posix())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = archive.with_name(archive.name + ".sha256")
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="ascii", newline="\n")
    return digest


def main() -> None:
    dist, work = ROOT / "dist", ROOT / "build"
    subprocess.run(  # noqa: S603 - argument list, our own interpreter
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--distpath",
            str(dist),
            "--workpath",
            str(work),
            str(PACKAGING / "netforensics.spec"),
        ],
        check=True,
        cwd=ROOT,
    )
    folder = dist / "NetForensics"
    add_documents(folder)
    archive = dist / f"NetForensics-{__version__}-windows-x64.zip"
    print(f"{archive}\nSHA-256 {zip_folder(folder, archive)}")


if __name__ == "__main__":
    main()
