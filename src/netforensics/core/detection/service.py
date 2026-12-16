"""Apply the rules to the latest complete runs of one evidence item."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import asdict, dataclass

from netforensics.config.detection import DetectionThresholds
from netforensics.core.correlation import latest_completed
from netforensics.core.detection.model import Detection, Rule
from netforensics.core.detection.rules import RULES, evaluate
from netforensics.core.evidence.hashing import CancelCheck, never_cancelled
from netforensics.core.models import AnalysisRun, utc_now
from netforensics.storage.database import Database
from netforensics.storage.repositories.audit_repository import AuditRepository
from netforensics.storage.repositories.finding_repository import (
    DetectionRun,
    Finding,
    FindingRepository,
    SupportingRecord,
)
from netforensics.storage.repositories.run_repository import RunRepository

MAX_EVIDENCE_LINKS = 500


@dataclass(frozen=True, slots=True)
class DetectionSummary:
    findings: int
    by_severity: dict[str, int]
    skipped_rules: tuple[str, ...]
    """Rules that had no input because an engine has no complete run."""


@dataclass(frozen=True, slots=True)
class FindingsReport:
    findings: list[Finding]
    examined: bool
    """False if detection never ran on the current analyses of this evidence."""
    skipped_rules: tuple[str, ...] = ()


def examined(last: DetectionRun | None, runs: dict[str, AnalysisRun]) -> bool:
    """Whether the last detection pass used these, the current, analyses."""
    if last is None:
        return False
    current = {engine: run.run_id for engine, run in runs.items()}
    return (last.tshark_run_id, last.zeek_run_id) == (current.get("tshark"), current.get("zeek"))


def skipped_rules(runs: dict[str, AnalysisRun]) -> tuple[str, ...]:
    """Rules without input, because an engine has no complete run."""
    available = {"connections": "zeek" in runs, "dns": bool(runs)}
    return tuple(rule.rule_id for rule in RULES if not available[rule.needs])


def _finding(
    rule: Rule, found: Detection, run: AnalysisRun, thresholds: DetectionThresholds
) -> Finding:
    digest = hashlib.sha256(found.subject.encode("utf-8")).hexdigest()[:16]
    return Finding(
        finding_id=f"{run.run_id}:{rule.rule_id}:{digest}",
        case_id=run.case_id,
        run_id=run.run_id,
        evidence_id=run.evidence_id,
        rule_id=rule.rule_id,
        rule_version=rule.version,
        title=found.title,
        severity=rule.severity,
        confidence=rule.confidence,
        description=rule.description,
        explanation=found.explanation,
        limitations=rule.limitations,
        parameters_json=json.dumps(
            {"thresholds": thresholds.for_rule(rule.rule_id), "observed": dict(found.observed)},
            sort_keys=True,
        ),
        ts_first_ns=found.ts_first_ns,
        ts_last_ns=found.ts_last_ns,
        created_at_utc=utc_now(),
        evidence_total=len(found.evidence),
        src_ip=found.src_ip,
        dst_ip=found.dst_ip,
        protocol=found.protocol,
    )


class DetectionService:
    def __init__(self, database: Database, thresholds: DetectionThresholds | None = None) -> None:
        self._database = database
        self.thresholds = thresholds or DetectionThresholds()

    def run(
        self, evidence_id: str, is_cancelled: CancelCheck = never_cancelled
    ) -> DetectionSummary | None:
        """Replace the findings. ``None`` if there is no complete analysis.

        Cancellation raises and leaves the previous findings untouched.
        """
        with self._database.connection() as conn:
            runs = latest_completed(RunRepository(conn).list_for_evidence(evidence_id))
            if not runs:
                return None
            tshark, zeek = runs.get("tshark"), runs.get("zeek")
            repository = FindingRepository(conn)
            connections = repository.connections(zeek.run_id) if zeek else None
            dns_run = tshark or zeek
            queries = repository.dns_queries(
                dns_run.run_id, "dns_query" if tshark else "dns_transaction"
            )
            found = []
            for rule, detection in evaluate(connections, queries, self.thresholds, is_cancelled):
                source = dns_run if rule.needs == "dns" else zeek
                finding = _finding(rule, detection, source, self.thresholds)
                found.append((finding, detection.evidence[:MAX_EVIDENCE_LINKS]))
            by_severity = dict(Counter(finding.severity for finding, _ in found))
            summary = DetectionSummary(len(found), by_severity, skipped_rules(runs))
            with self._database.transaction(conn):
                repository.delete_for_evidence(evidence_id)
                for finding, evidence in found:
                    repository.insert(finding, evidence)
                repository.save_run(
                    DetectionRun(
                        evidence_id,
                        tshark.run_id if tshark else None,
                        zeek.run_id if zeek else None,
                        json.dumps(asdict(self.thresholds), sort_keys=True),
                        utc_now(),
                    )
                )
                AuditRepository(conn).append(
                    "detection.completed",
                    "evidence",
                    evidence_id,
                    {
                        "case_id": dns_run.case_id,
                        "tshark_run_id": tshark.run_id if tshark else None,
                        "zeek_run_id": zeek.run_id if zeek else None,
                        "findings": len(found),
                        "by_severity": by_severity,
                        "skipped_rules": list(summary.skipped_rules),
                    },
                )
        return summary

    def report(self, evidence_id: str, severity: str | None = None) -> FindingsReport:
        with self._database.connection() as conn:
            runs = latest_completed(RunRepository(conn).list_for_evidence(evidence_id))
            repository = FindingRepository(conn)
            current = {engine: run.run_id for engine, run in runs.items()}
            checked = examined(repository.last_run(evidence_id), runs)
            findings = repository.list(list(current.values()), severity) if current else []
        return FindingsReport(findings, checked, skipped_rules(runs) if runs else ())

    def supporting(self, finding_id: str, limit: int = 20) -> list[SupportingRecord]:
        with self._database.connection() as conn:
            return FindingRepository(conn).supporting(finding_id, limit)
