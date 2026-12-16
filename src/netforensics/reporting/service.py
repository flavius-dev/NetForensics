"""Write the report files of one case, with a manifest of what they are.

The files are built in a hidden folder that gets its final name only when all
of them are complete, so a cancelled or failed report leaves nothing behind.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import uuid
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netforensics import __version__
from netforensics.core.audit import AuditService
from netforensics.core.errors import (
    NetForensicsError,
    NotFoundError,
    OperationCancelled,
    ValidationError,
)
from netforensics.core.evidence.hashing import (
    CancelCheck,
    ProgressCallback,
    digest_file,
    never_cancelled,
    no_progress,
)
from netforensics.core.evidence.service import EvidenceService, VerificationResult
from netforensics.core.models import Case, Evidence, utc_now
from netforensics.logging_setup import LOGGER_NAME
from netforensics.reporting import html
from netforensics.reporting.collect import (
    EvidenceSection,
    case_content,
    executive_summary,
    limitations,
)
from netforensics.reporting.json_writer import write_json
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository
from netforensics.storage.repositories.case_repository import CaseRepository
from netforensics.storage.repositories.evidence_repository import EvidenceRepository

logger = logging.getLogger(LOGGER_NAME)

FORMATS = ("json", "html", "pdf")
JSON_NAME = "report.json"
HTML_NAME = "report.html"
PDF_NAME = "report.pdf"
MANIFEST_NAME = "manifest.json"


PdfRenderer = Callable[[str, Path, str, ProgressCallback, CancelCheck], None]
"""``(html, target file, page footer, progress, is_cancelled)``. Supplied by the
application, because laying out a PDF needs Qt."""

# Shares of the progress bar, in permille.
_VERIFIED, _WRITTEN, _DONE = 500, 750, 1000


@dataclass(frozen=True, slots=True)
class ReportResult:
    directory: Path
    files: tuple[str, ...]
    content_sha256: str
    integrity: dict[str, str]
    """Verification status by evidence file name."""


class ReportService:
    def __init__(
        self, database: Database, reports_dir: Path, pdf_renderer: PdfRenderer | None = None
    ) -> None:
        self._database = database
        self._reports_dir = reports_dir
        self._pdf_renderer = pdf_renderer

    def generate(
        self,
        case_id: str,
        evidence_ids: Collection[str] | None = None,
        formats: Collection[str] = FORMATS,
        analyst_summary: str = "",
        progress: ProgressCallback = no_progress,
        is_cancelled: CancelCheck = never_cancelled,
    ) -> ReportResult:
        """``evidence_ids=None`` means every evidence item of the case."""
        if not formats or set(formats) - set(FORMATS):
            raise ValidationError("Choose at least one of the formats: " + ", ".join(FORMATS))
        if "pdf" in formats and self._pdf_renderer is None:
            raise ValidationError("PDF output is not available here.")
        case, items = self._load(case_id, evidence_ids)

        def span(low: int, high: int) -> ProgressCallback:
            def report(done: int, total: int) -> None:
                share = min(1.0, done / total) if total else 1.0
                progress(int(low + (high - low) * share), _DONE)

            return report

        integrity = self._verify(items, span(0, _VERIFIED), is_cancelled)
        audit = AuditService(self._database).verify(is_cancelled)
        generation = {
            "generated_at_utc": utc_now(),
            "application_version": __version__,
            "analyst_summary": analyst_summary.strip(),
            "audit_log": (
                f"chain verified, {audit.entries_checked:,} entries, last hash {audit.head_hash}"
                if audit.ok
                else f"CHAIN VERIFICATION FAILED: {audit.reason}"
            ),
        }

        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        parent = self._reports_dir / case.case_id
        partial = parent / f".partial-{uuid.uuid4().hex}"
        directory = parent / stamp
        try:
            partial.mkdir(parents=True)
            try:
                digest, page = self._write(
                    partial, case, items, integrity, generation, formats, is_cancelled
                )
                progress(_WRITTEN, _DONE)
                if "pdf" in formats and self._pdf_renderer is not None:
                    footer = f"Content SHA-256 {digest}"
                    self._pdf_renderer(
                        page, partial / PDF_NAME, footer, span(_WRITTEN, _DONE), is_cancelled
                    )
                names = tuple(sorted(path.name for path in partial.iterdir()))
                manifest = self._manifest(partial, case, items, integrity, generation, digest)
                partial.rename(directory)
            finally:
                if partial.exists():
                    shutil.rmtree(partial, ignore_errors=True)
        except OSError as exc:
            raise NetForensicsError(f"Cannot write the report: {exc.strerror or exc}") from exc

        with self._database.connection() as conn, self._database.transaction(conn):
            AuditRepository(conn).append(
                "report.generated",
                "case",
                case.case_id,
                {
                    "case_id": case.case_id,
                    "report": stamp,
                    "content_sha256": digest,
                    "manifest_sha256": manifest,
                    "evidence_ids": [item.evidence_id for item in items],
                },
            )
        logger.info("Report generated", extra={"case_id": case.case_id, "report": stamp})
        progress(_DONE, _DONE)
        return ReportResult(
            directory,
            (*names, MANIFEST_NAME),
            digest,
            {item.file_name: str(integrity[item.evidence_id].status) for item in items},
        )

    def _load(
        self, case_id: str, evidence_ids: Collection[str] | None
    ) -> tuple[Case, list[Evidence]]:
        with self._database.connection() as conn:
            case = CaseRepository(conn).get(case_id)
            if case is None:
                raise NotFoundError("The case no longer exists.")
            items = EvidenceRepository(conn).list_for_case(case_id)
        if evidence_ids is not None:
            if set(evidence_ids) - {item.evidence_id for item in items}:
                raise NotFoundError("Some of the chosen evidence is not in this case.")
            items = [item for item in items if item.evidence_id in set(evidence_ids)]
        if not items:
            raise ValidationError("There is no evidence to report on.")
        return case, sorted(items, key=lambda item: (item.imported_at_utc, item.evidence_id))

    def _verify(
        self, items: Sequence[Evidence], progress: ProgressCallback, is_cancelled: CancelCheck
    ) -> dict[str, VerificationResult]:
        """Re-hash every original; progress counts their bytes."""
        service = EvidenceService(self._database)
        total = sum(item.file_size_bytes for item in items) or 1
        done, results = 0, {}
        for item in items:
            results[item.evidence_id] = service.verify(
                item.evidence_id,
                lambda read, _size, before=done: progress(min(before + read, total), total),
                is_cancelled,
            )
            done += item.file_size_bytes
        return results

    def _write(
        self,
        folder: Path,
        case: Case,
        items: Sequence[Evidence],
        integrity: dict[str, VerificationResult],
        generation: dict[str, Any],
        formats: Collection[str],
        is_cancelled: CancelCheck,
    ) -> tuple[str, str]:
        """Write JSON and HTML; return the content hash and the page for the PDF."""
        page = ""

        def checked(rows: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
            for row in rows:
                if is_cancelled():
                    raise OperationCancelled("Report cancelled.")
                yield row

        with self._database.connection() as conn:
            # One read snapshot, even if an analysis finishes meanwhile.
            conn.execute("BEGIN")
            try:
                sections = []
                for item in items:
                    sections.append(EvidenceSection(conn, item, integrity[item.evidence_id]))
                    if is_cancelled():
                        raise OperationCancelled("Report cancelled.")
                described = [section.content for section in sections]
                content = {
                    "case": case_content(case),
                    "executive_summary": executive_summary(described),
                    "limitations": limitations(described),
                }

                def with_timelines(
                    entries: Callable[[EvidenceSection], Iterable[dict[str, Any]]],
                ) -> dict[str, Any]:
                    evidence = [
                        section.content
                        | {
                            "timeline": {
                                "total": section.timeline_total,
                                "entries": entries(section),
                            }
                        }
                        for section in sections
                    ]
                    return content | {"evidence": evidence}

                complete = with_timelines(lambda section: checked(section.timeline()))
                digest = self._write_json(folder, complete, generation, "json" in formats)
                if "html" in formats or "pdf" in formats:
                    preview = with_timelines(
                        lambda section: list(section.timeline(html.TIMELINE_LIMIT))
                    )
                    page = html.render(preview, generation, digest)
                    if "html" in formats:
                        (folder / HTML_NAME).write_text(page, encoding="utf-8", newline="\n")
            finally:
                conn.execute("ROLLBACK")
        return digest, page

    @staticmethod
    def _write_json(
        folder: Path, content: dict[str, Any], generation: dict[str, Any], keep: bool
    ) -> str:
        """Hash the content, writing the JSON report on the way if it is wanted."""
        digest = hashlib.sha256()
        handle = (folder / JSON_NAME).open("w", encoding="ascii", newline="") if keep else None

        def write_content(piece: str) -> None:
            digest.update(piece.encode("ascii"))
            if handle:
                handle.write(piece)

        try:
            if handle:
                handle.write('{"content":')
            write_json(write_content, content)
            if handle:
                handle.write(f',"content_sha256":"{digest.hexdigest()}"')
                handle.write(',"format":"netforensics-report","format_version":1,"generation":')
                write_json(handle.write, generation)
                handle.write("}")
        finally:
            if handle:
                handle.close()
        return digest.hexdigest()

    @staticmethod
    def _manifest(
        folder: Path,
        case: Case,
        items: Sequence[Evidence],
        integrity: dict[str, VerificationResult],
        generation: dict[str, Any],
        digest: str,
    ) -> str:
        """Write the manifest and return its own SHA-256, for the audit log."""
        files = []
        for path in sorted(folder.iterdir()):
            hashed = digest_file(path)
            files.append({"name": path.name, "bytes": hashed.size_bytes, "sha256": hashed.sha256})
        manifest = {
            "format": "netforensics-manifest",
            "format_version": 1,
            "case_id": case.case_id,
            "generated_at_utc": generation["generated_at_utc"],
            "application_version": generation["application_version"],
            "content_sha256": digest,
            "evidence": [
                {
                    "evidence_id": item.evidence_id,
                    "file_name": item.file_name,
                    "file_size_bytes": item.file_size_bytes,
                    "sha256_at_import": item.sha256_at_import,
                    "integrity": str(integrity[item.evidence_id].status),
                }
                for item in items
            ],
            "files": files,
        }
        data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")
        (folder / MANIFEST_NAME).write_bytes(data)
        return hashlib.sha256(data).hexdigest()
