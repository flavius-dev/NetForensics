from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from netforensics.core.audit import AuditService
from netforensics.core.detection.service import DetectionService
from netforensics.core.errors import OperationCancelled, ValidationError
from netforensics.reporting import html
from netforensics.reporting.json_writer import write_json
from netforensics.reporting.service import ReportResult, ReportService
from netforensics.storage.database import Database
from test_timeline import analyzed

HOSTILE = '<script>alert("x")</script>‮exe.txt'


def case_of(database: Database, evidence_id: str) -> tuple[str, Path]:
    with database.connection() as conn:
        row = conn.execute(
            "SELECT case_id, original_path FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
    return row["case_id"], Path(row["original_path"])


def generate(
    database: Database, tmp_path: Path, evidence_id: str, **options: object
) -> tuple[ReportResult, dict | None]:
    case_id, _ = case_of(database, evidence_id)
    options.setdefault("formats", ["json", "html"])
    result = ReportService(database, tmp_path / "reports").generate(case_id, **options)
    report = result.directory / "report.json"
    return result, json.loads(report.read_text("ascii")) if report.exists() else None


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def test_streamed_json_is_canonical() -> None:
    value = {"b": [1, 0.5, None, True, "é"], "a": {"z": [], "y": {}}}
    pieces: list[str] = []
    write_json(pieces.append, value | {"c": iter([{"k": 1}])})
    assert "".join(pieces) == canonical(value | {"c": [{"k": 1}]})


def test_report_files_hashes_and_manifest(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    DetectionService(database).run(evidence_id)

    result, report = generate(database, tmp_path, evidence_id)

    assert result.files == ("report.html", "report.json", "manifest.json")
    content_hash = hashlib.sha256(canonical(report["content"]).encode("ascii")).hexdigest()
    assert content_hash == report["content_sha256"] == result.content_sha256
    manifest_bytes = (result.directory / "manifest.json").read_bytes()
    for entry in json.loads(manifest_bytes)["files"]:
        data = (result.directory / entry["name"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]
    [section] = report["content"]["evidence"]
    assert section["integrity"]["status"] == "match"
    assert section["detection"]["state"] == "current"
    assert section["timeline"]["total"] == len(section["timeline"]["entries"]) == 4
    used = {run["engine"] for run in section["analyses"] if run["used_in_report"]}
    assert used == {"tshark", "zeek"}
    page = (result.directory / "report.html").read_text("utf-8")
    assert result.content_sha256 in page and section["sha256_at_import"] in page
    # No local folder names in either report.
    assert tmp_path.name not in page and tmp_path.name not in canonical(report["content"])
    entry = AuditService(database).recent(1)[0]
    assert entry.action == "report.generated"
    assert hashlib.sha256(manifest_bytes).hexdigest() in entry.details_json
    assert AuditService(database).verify().ok


def test_same_stored_results_give_the_same_content(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    first, _ = generate(database, tmp_path, evidence_id)
    second, report = generate(database, tmp_path, evidence_id, analyst_summary="Reviewed.")

    assert first.content_sha256 == second.content_sha256
    assert first.directory != second.directory
    assert report["generation"]["analyst_summary"] == "Reviewed."


def test_what_is_missing_is_said(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    _, original = case_of(database, evidence_id)
    with database.connection() as conn:
        conn.execute(
            "UPDATE analysis_runs SET status = 'failed' "
            "WHERE json_extract(config_json, '$.engine') = 'zeek'"
        )
    original.write_bytes(original.read_bytes() + b"changed")

    result, report = generate(database, tmp_path, evidence_id)

    said = "\n".join(report["content"]["limitations"])
    assert result.integrity == {"a.pcap": "mismatch"}
    assert "integrity: mismatch" in said and "no complete Zeek analysis" in said
    assert "analysis started" in said and "is failed" in said
    summary = "\n".join(report["content"]["executive_summary"])
    assert "detection has not been run" in summary and "no findings" not in summary
    original.unlink()
    result, _ = generate(database, tmp_path, evidence_id)
    assert result.integrity == {"a.pcap": "missing"}


def test_hostile_text_stays_text(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    with database.connection() as conn:
        conn.execute("UPDATE events SET description = ?, details_json = '{}'", (HOSTILE,))
        conn.execute("UPDATE cases SET name = ?", (HOSTILE,))

    result, _ = generate(database, tmp_path, evidence_id, analyst_summary=HOSTILE)

    page = (result.directory / "report.html").read_text("utf-8")
    assert "<script" not in page and "‮" not in page
    assert "&lt;script&gt;" in page and "\\u202e" in page
    assert "default-src 'none'" in page
    assert html.text("a\x00b") == "a\\u0000b"


def test_formats_choice_and_bad_requests(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    result, report = generate(database, tmp_path, evidence_id, formats=["html"])
    assert result.files == ("report.html", "manifest.json") and report is None
    with pytest.raises(ValidationError):
        generate(database, tmp_path, evidence_id, formats=[])
    with pytest.raises(ValidationError):
        generate(database, tmp_path, evidence_id, evidence_ids=[])


def test_cancelling_leaves_no_files(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    case_id, _ = case_of(database, evidence_id)
    reports = tmp_path / "reports"

    def cancel_while_writing() -> bool:
        return any(reports.rglob(".partial-*"))

    with pytest.raises(OperationCancelled):
        ReportService(database, reports).generate(
            case_id, formats=["json", "html"], is_cancelled=cancel_while_writing
        )

    assert not list(reports.rglob("*.*"))
    assert "report.generated" not in [e.action for e in AuditService(database).recent()]


def test_error_messages_do_not_name_local_folders(database: Database, tmp_path: Path) -> None:
    evidence_id = analyzed(database, tmp_path)
    _, original = case_of(database, evidence_id)
    linux = "/mnt/" + original.drive[:1].lower() + original.as_posix()[2:]
    message = f'tshark: The file "{original}" is damaged; see {linux} and {Path.home()}\\x'
    with database.connection() as conn:
        conn.execute("UPDATE analysis_runs SET status = 'failed', error_message = ?", (message,))

    result, report = generate(database, tmp_path, evidence_id)

    errors = [run["error"] for run in report["content"]["evidence"][0]["analyses"]]
    assert all("a.pcap" in e and "is damaged" in e for e in errors)
    everything = canonical(report["content"]) + (result.directory / "report.html").read_text(
        "utf-8"
    )
    assert tmp_path.name not in everything and Path.home().name not in everything
