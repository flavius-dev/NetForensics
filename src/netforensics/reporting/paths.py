"""Keep local folder names out of text that goes into a report.

Tool messages quote the paths they were given. Folder names can name the user
or the client, and the report only needs the file name.
"""

from __future__ import annotations

import re
from pathlib import Path


def _spellings(folder: Path) -> list[str]:
    """The ways Windows, Python and WSL write the same folder."""
    forward = folder.as_posix()
    spellings = [str(folder), forward]
    if re.match(r"[A-Za-z]:/", forward):
        spellings.append(f"/mnt/{forward[0].lower()}{forward[2:]}")
    return spellings


def without_folders(text: str | None, evidence: Path) -> str | None:
    """``text`` with the evidence folder removed and the home folder abbreviated."""
    if text is None:
        return None
    replacements = [
        (spelling, replacement)
        for folder, replacement in ((evidence.parent, ""), (Path.home(), "~"))
        # A drive or file system root names nobody, and removing it garbles text.
        if folder != Path(folder.anchor)
        for spelling in _spellings(folder)
    ]
    # Longest first: the evidence folder is often inside the home folder.
    for spelling, replacement in sorted(replacements, key=lambda item: -len(item[0])):
        pattern = re.escape(spelling) + (r"[\\/]" if not replacement else r"(?=[\\/]|\b)")
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    return text
