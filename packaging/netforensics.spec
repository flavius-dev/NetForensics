# PyInstaller build description. Run through packaging/build_release.py.
#
# One folder, not one file: the Qt libraries stay separate and replaceable, as
# the LGPL requires, and start-up does not unpack anything.

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

root = Path(SPECPATH).parent

analysis = Analysis(
    [str(root / "packaging" / "entry.py")],
    pathex=[str(root / "src")],
    datas=collect_data_files("netforensics"),
    hiddenimports=["netforensics.storage.migrations"],
    excludes=["tkinter", "pytest", "PyInstaller"],
)
python_archive = PYZ(analysis.pure)
executable = EXE(
    python_archive,
    analysis.scripts,
    exclude_binaries=True,
    name="NetForensics",
    console=False,
    icon=str(root / "src" / "netforensics" / "desktop" / "resources" / "netforensics.ico"),
    upx=False,
)
COLLECT(executable, analysis.binaries, analysis.datas, name="NetForensics", upx=False)
