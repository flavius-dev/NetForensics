"""Run the detection rules on public captures and compare with what they contain.

The captures are not part of the repository; ``docs/EVALUATION.md`` says where to
get them. Default thresholds are used, in a throwaway data folder, so the cases
of the person running this are not touched.

    .\\.venv\\Scripts\\python.exe scripts\\evaluate.py D:\\NetForensicsData\\eval
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from netforensics.config.settings import DEFAULT_ZEEK_PATH
from netforensics.core.analysis import AnalysisService
from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.engines.zeek import locate_zeek
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import RunStatus
from netforensics.storage.database import Database


@dataclass(frozen=True, slots=True)
class Capture:
    path: str
    sha256: str
    content: str
    expected: frozenset[str]
    """Rules that should fire, decided from the source's description before any run."""


def _capture(path: str, sha256: str, content: str, *expected: str) -> Capture:
    return Capture(path, sha256, content, frozenset(expected))


CAPTURES = (
    _capture(
        "normal4/2015-03-24_capture1-only-dns.pcap",
        "7fbefbe1a18867bc683f59890cbc0124e5f6166e5aa13035fcf1ccf2f06f7ae4",
        "Normal home network, DNS only",
    ),
    _capture(
        "normal6/2013-10-21_capture-1-only-dns.pcap",
        "194469ec9915933961214993e3a157972191941423391a5a6d129869a409997e",
        "Normal university notebook, DNS only",
    ),
    _capture(
        "normal13/2017-07-03_capture-win2.pcap",
        "ebd495484e66dea49a7ff95f9ae7415b6a51a963713014ac0e822d2828afb2c7",
        "Normal: one visit to a bank site",
    ),
    _capture(
        "nmap/extracted/nmap_standard_scan",
        "f59479ce3b783ad0a17833875fc1abb7240c81395559b3e194105aaa9233f2be",
        "nmap, default port scan",
        "NET-002",
    ),
    _capture(
        "nmap/extracted/nmap_OS_scan",
        "12b463952878bf017420d6a4c983e46f5fdf85d3045b6757cbd75a5acd758fcc",
        "nmap OS scan, ports filtered",
        "NET-002",
    ),
    _capture(
        "nmap/extracted/nmap_OS_scan_succesful",
        "2eaca3a56fbdc1c95338ae85f00567fae41daa7d791293133094f544fe869459",
        "nmap OS scan",
        "NET-002",
    ),
    _capture(
        "nmap/extracted/nmap_ACK_scan_on_port_80",
        "3749f9ca8fec27a89c6322da4e3421f2c29dff17de9503d74aeb1b3226fc11b1",
        "nmap ACK scan of one port",
    ),
    _capture(
        "nmap/extracted/nmap_ACK_scan_on_port_80_2",
        "dcade767862f4a70d11134559bf397e4af7243684efc8e9dd313e17e0d1d2efa",
        "nmap spoofed ACK scan of one port",
    ),
    _capture(
        "nmap/extracted/nmap_zombie_scan",
        "c47d75edcafdd570e1381d48cf77e8895fd9526a5f1273afa9ae6ea727ec7817",
        "nmap idle scan of one port",
    ),
)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evaluate(capture: Capture, folder: Path, work: Path) -> tuple[str, list[str]]:
    """A table row and the explanations of the findings."""
    path = folder / capture.path
    if capture.sha256 and _digest(path) != capture.sha256:
        raise SystemExit(f"{capture.path} differs from the evaluated file.")
    database = Database(work / "evaluation.db")
    database.migrate()
    case = CaseService(database).create(path.name)
    item = EvidenceService(database).import_evidence(case.case_id, path)
    analysis = AnalysisService(
        database, work / "temp", zeek_factory=lambda: locate_zeek(DEFAULT_ZEEK_PATH)
    )
    results, _ = analysis.analyze_and_correlate(item.evidence_id)
    failed = [f"{r.engine}: {r.message}" for r in results if r.status is not RunStatus.COMPLETED]
    detection = DetectionService(database)
    detection.run(item.evidence_id)
    findings = detection.report(item.evidence_id).findings
    fired = sorted({f.rule_id for f in findings})
    packets = sum(r.packets for r in results)
    connections = sum(r.connections for r in results)
    missed = capture.expected - set(fired)
    extra = set(fired) - capture.expected
    verdict = "as expected" if not (missed or extra) else ""
    if missed:
        verdict = f"missed {', '.join(sorted(missed))}"
    if extra:
        verdict = f"{verdict + '; ' if verdict else ''}unexpected {', '.join(sorted(extra))}"
    if failed:
        verdict = f"{verdict}; analysis failed ({'; '.join(failed)})"
    row = (
        f"| `{path.name}` | {capture.content} | {packets:,} | {connections:,} | "
        f"{', '.join(sorted(capture.expected)) or 'none'} | {', '.join(fired) or 'none'} | "
        f"{verdict} |"
    )
    details = [f"{path.name}: {f.rule_id} {f.title} | {f.explanation}" for f in findings]
    return row, details


def main() -> None:
    folder = Path(sys.argv[1])
    print("| Capture | Content | Packets | Connections | Expected | Found | Result |")
    print("|---|---|---|---|---|---|---|")
    details: list[str] = []
    for capture in CAPTURES:
        with tempfile.TemporaryDirectory(dir=folder, prefix="run-") as work:
            row, found = evaluate(capture, folder, Path(work))
        print(row, flush=True)
        details += found
    print()
    print("\n".join(details))


if __name__ == "__main__":
    main()
