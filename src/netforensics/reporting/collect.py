"""Gather what a report says from the database, as plain JSON-ready values.

Everything comes from stored results, so the same database gives the same
content. The caller supplies a connection that holds one read snapshot.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from netforensics.core.correlation import latest_completed
from netforensics.core.detection.service import MAX_EVIDENCE_LINKS, examined, skipped_rules
from netforensics.core.evidence.service import VerificationResult
from netforensics.core.formatting import endpoint_text, time_text
from netforensics.core.models import AnalysisRun, Case, Evidence, RunStatus, VerificationStatus
from netforensics.core.protocols import PROTOCOLS, capture_summaries
from netforensics.reporting.paths import without_folders
from netforensics.storage.repositories.finding_repository import Finding, FindingRepository
from netforensics.storage.repositories.protocol_repository import ProtocolRepository
from netforensics.storage.repositories.report_repository import ReportRepository
from netforensics.storage.repositories.run_repository import RunRepository
from netforensics.storage.repositories.timeline_repository import (
    TimelineEntry,
    TimelineFilter,
    TimelineRepository,
)

MAX_FINDINGS = 1000
SEVERITIES = ("critical", "high", "medium", "low", "informational")
ENGINE_NAMES = {"tshark": "TShark", "zeek": "Zeek"}

STANDING_LIMITATIONS = (
    "Findings are rule-based indicators, not verdicts. Each may have a legitimate "
    "explanation. Confidence is a fixed value per rule, not a probability.",
    "Links between TShark and Zeek results are inferred and labelled exact, strong or "
    "probabilistic.",
    "Only metadata extracted by TShark and Zeek is examined. Packet payloads are not "
    "stored, encrypted content is not decrypted and URL parameter values are masked.",
    "The absence of a finding does not show that the traffic is harmless.",
    "The audit log is hash-chained, so changes to it are detectable if its last hash is "
    "kept elsewhere. It is not tamper-proof. This report is not a certification and makes "
    "no claim of legal admissibility.",
)


def timeline_row(entry: TimelineEntry) -> dict[str, Any]:
    return {
        "time_utc": time_text(entry.ts_ns),
        "ts_ns": entry.ts_ns,
        "type": entry.entry_type,
        "source": endpoint_text(entry.src_ip, entry.src_port),
        "destination": endpoint_text(entry.dst_ip, entry.dst_port),
        "protocol": entry.protocol,
        "seen_by": entry.source,
        "correlation": entry.correlation,
        "frame": entry.frame_number,
        "description": entry.description,
    }


def _run(run: AnalysisRun, used: bool, item: Evidence) -> dict[str, Any]:
    versions = json.loads(run.tool_versions_json)
    return {
        "run_id": run.run_id,
        "engine": run.engine,
        "status": str(run.status),
        "used_in_report": used,
        "started_at_utc": run.started_at_utc,
        "finished_at_utc": run.finished_at_utc,
        "configuration": json.loads(run.config_json),
        # Program locations can name the user; the version identifies the tool.
        "tool_versions": {
            key: Path(value).name if key.endswith(("_path", "_command")) else value
            for key, value in versions.items()
        },
        "sha256_before": run.sha256_before,
        "sha256_after": run.sha256_after,
        "hashes_match_import": all(
            value == item.sha256_at_import for value in (run.sha256_before, run.sha256_after)
        ),
        "error": without_folders(run.error_message, Path(item.original_path)),
    }


def _finding(repository: FindingRepository, finding: Finding) -> dict[str, Any]:
    records = repository.supporting(finding.finding_id, MAX_EVIDENCE_LINKS)
    values = asdict(finding)
    parameters = json.loads(values.pop("parameters_json"))
    # When the pass was run is not part of what was found.
    del values["created_at_utc"], values["case_id"], values["evidence_id"]
    return values | {
        "first_seen_utc": time_text(finding.ts_first_ns),
        "last_seen_utc": time_text(finding.ts_last_ns),
        "parameters": parameters,
        "records": [
            {
                "kind": record.kind,
                "reference": record.reference,
                "time_utc": time_text(record.ts_ns),
                "summary": record.summary,
                "frames": list(record.frames),
                "frames_note": record.frames_note,
            }
            for record in records
        ],
    }


def _statistics(conn: sqlite3.Connection, runs: Mapping[str, AnalysisRun]) -> dict[str, Any]:
    repository = ReportRepository(conn)
    ids = {engine: run.run_id for engine, run in sorted(runs.items())}
    result: dict[str, Any] = {
        "events": {engine: repository.event_types(run_id) for engine, run_id in ids.items()}
    }
    if "tshark" in ids:
        result["packets"] = repository.packet_totals(ids["tshark"])
        result["packet_protocols"] = repository.packet_protocols(ids["tshark"])
    if "zeek" in ids:
        result["connections"] = repository.connection_count(ids["zeek"])
        result["top_sources"] = repository.top_addresses(ids["zeek"], "src_ip")
        result["top_destinations"] = repository.top_addresses(ids["zeek"], "dst_ip")
        result["correlations"] = repository.correlation_methods(ids["zeek"])
    protocols = ProtocolRepository(conn)
    result["protocol_summaries"] = [
        line for spec in PROTOCOLS.values() for line in capture_summaries(protocols, spec, ids)
    ]
    return result


class EvidenceSection:
    """One evidence item: its part of the content and its timeline."""

    def __init__(
        self, conn: sqlite3.Connection, item: Evidence, integrity: VerificationResult
    ) -> None:
        all_runs = RunRepository(conn).list_for_evidence(item.evidence_id)
        runs = latest_completed(all_runs)
        used = {run.run_id for run in runs.values()}
        self._timeline = TimelineRepository(conn)
        self._run_ids = {engine: run.run_id for engine, run in sorted(runs.items())}
        self.timeline_total = self._timeline.count(self._run_ids, TimelineFilter())

        findings_repository = FindingRepository(conn)
        last = findings_repository.last_run(item.evidence_id)
        state = "current" if examined(last, runs) else "outdated" if last else "not_run"
        findings = (
            findings_repository.list(list(self._run_ids.values()), limit=MAX_FINDINGS)
            if state == "current"
            else []
        )
        self.content: dict[str, Any] = {
            "evidence_id": item.evidence_id,
            "file_name": item.file_name,
            "file_format": str(item.file_format),
            "file_size_bytes": item.file_size_bytes,
            "sha256_at_import": item.sha256_at_import,
            "imported_at_utc": item.imported_at_utc,
            "notes": item.notes,
            "integrity": {
                "status": str(integrity.status),
                "expected_sha256": integrity.expected_sha256,
                "actual_sha256": integrity.actual_sha256,
                "message": without_folders(integrity.message, Path(item.original_path)),
            },
            # Oldest first.
            "analyses": [_run(run, run.run_id in used, item) for run in reversed(all_runs)],
            "detection": {
                "state": state,
                "finished_at_utc": last.finished_at_utc if last else None,
                "thresholds": json.loads(last.thresholds_json) if last else None,
                "rules_without_input": list(skipped_rules(runs)),
            },
            "statistics": _statistics(conn, runs),
            "findings": [_finding(findings_repository, finding) for finding in findings],
        }

    def timeline(self, limit: int = -1) -> Iterator[dict[str, Any]]:
        for entry in self._timeline.iterate(self._run_ids, TimelineFilter(), limit):
            yield timeline_row(entry)


def case_content(case: Case) -> dict[str, Any]:
    return {
        "case_id": case.case_id,
        "name": case.name,
        "description": case.description,
        "analyst": case.analyst,
        "status": str(case.status),
        "created_at_utc": case.created_at_utc,
    }


def executive_summary(sections: Sequence[Mapping[str, Any]]) -> list[str]:
    """Counted facts only; no judgement about the traffic."""
    lines = [f"Evidence files in this report: {len(sections)}."]
    for section in sections:
        name, statistics = section["file_name"], section["statistics"]
        counts = []
        if "packets" in statistics:
            counts.append(f"{statistics['packets']['packets']:,} packets")
        if "connections" in statistics:
            counts.append(f"{statistics['connections']:,} connections")
        lines.append(f"{name}: {', '.join(counts) if counts else 'no complete analysis'}.")
        detection = section["detection"]["state"]
        if detection != "current":
            reason = (
                "detection has not been run"
                if detection == "not_run"
                else "detection was run on earlier analyses only"
            )
            lines.append(f"{name}: findings are unknown because {reason}.")
            continue
        found = [finding["severity"] for finding in section["findings"]]
        if not found:
            lines.append(f"{name}: the rules that had input reported no findings.")
            continue
        by_severity = ", ".join(f"{found.count(s)} {s}" for s in SEVERITIES if s in found)
        lines.append(f"{name}: {len(found)} finding(s) ({by_severity}).")
    return lines


def limitations(sections: Sequence[Mapping[str, Any]]) -> list[str]:
    """What is specific to this report, then what applies to every report."""
    lines = []
    for section in sections:
        name = section["file_name"]
        status = section["integrity"]["status"]
        if status != VerificationStatus.MATCH:
            lines.append(
                f"{name}: the original file could not be confirmed (integrity: {status}). The "
                "results below describe the content that had the hash recorded at import."
            )
        analyses = section["analyses"]
        used = {run["engine"] for run in analyses if run["used_in_report"]}
        lines += [
            f"{name}: no complete {title} analysis; what only {title} reports is missing."
            for engine, title in ENGINE_NAMES.items()
            if engine not in used
        ]
        lines += [
            f"{name}: a {ENGINE_NAMES.get(run['engine'], run['engine'])} analysis started "
            f"{run['started_at_utc']} is {run['status']}; its partial results are not used."
            for run in analyses
            if run["status"] != RunStatus.COMPLETED
        ]
        lines += [
            f"{name}: analysis {run['run_id']} recorded a file hash that differs from the "
            "one at import."
            for run in analyses
            if run["used_in_report"] and not run["hashes_match_import"]
        ]
        detection = section["detection"]
        if detection["state"] != "current":
            lines.append(f"{name}: no detection results exist for the analyses used here.")
        elif detection["rules_without_input"]:
            rules = ", ".join(detection["rules_without_input"])
            lines.append(f"{name}: rules not applied for lack of input: {rules}.")
        if len(section["findings"]) >= MAX_FINDINGS:
            lines.append(f"{name}: only the first {MAX_FINDINGS:,} findings are included.")
        lines += [
            f"{name}: {f['rule_id']} lists {len(f['records']):,} of {f['evidence_total']:,} "
            "supporting records."
            for f in section["findings"]
            if len(f["records"]) < f["evidence_total"]
        ]
    return [*lines, *STANDING_LIMITATIONS]
