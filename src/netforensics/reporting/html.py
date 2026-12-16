"""The report as one self-contained page: no scripts, no external resources.

Simple tables only, so that Qt's rich text engine can also lay it out as PDF.
All text goes through :func:`text`, because names, URIs and the like come from
the capture and may be hostile.
"""

from __future__ import annotations

import html
import json
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from netforensics.core.formatting import time_text

TIMELINE_LIMIT = 200
RECORD_LIMIT = 50

_STYLE = """
body { font-family: "Segoe UI", sans-serif; font-size: 10pt; color: #1b1f24; }
h1 { font-size: 18pt; } h2 { font-size: 14pt; margin-top: 18px; }
h3 { font-size: 11pt; margin-top: 12px; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #c8cdd3; padding: 3px 6px; text-align: left; vertical-align: top;
         word-break: break-all; }
th { background: #eef1f4; }
.note { color: #57606a; }
"""


def text(value: Any) -> str:
    """Escaped text in which control and direction-changing characters are visible."""
    if value is None:
        return ""
    shown = "".join(
        f"\\u{ord(c):04x}" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp") else c
        for c in str(value)
    )
    return html.escape(shown, quote=True)


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    if not rows:
        return '<p class="note">None.</p>'
    head = "".join(f"<th>{text(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{text(cell)}</td>" for cell in row) + "</tr>\n" for row in rows
    )
    return (
        '<table border="1" cellspacing="0" cellpadding="3" width="100%">'
        f"<tr>{head}</tr>\n{body}</table>\n"
    )


def _list(lines: Sequence[str]) -> str:
    return "<ul>" + "".join(f"<li>{text(line)}</li>\n" for line in lines) + "</ul>\n"


def _frames(record: Mapping[str, Any]) -> str:
    listed = ", ".join(map(str, record["frames"])) or "none linked"
    note = record["frames_note"]
    return f"{listed} ({note})" if note else listed


def _finding(finding: Mapping[str, Any]) -> str:
    records = finding["records"][:RECORD_LIMIT]
    rows = [(r["time_utc"], r["kind"], r["reference"], r["summary"], _frames(r)) for r in records]
    period = f"{finding['first_seen_utc']} to {finding['last_seen_utc']}"
    facts = (
        ("What the rule looks for", finding["description"]),
        ("Why it triggered", finding["explanation"]),
        ("Limitations", finding["limitations"]),
        ("Confidence", finding["confidence"]),
        ("Time range (UTC)", period),
        ("Parameters", json.dumps(finding["parameters"], sort_keys=True)),
        ("Finding ID", finding["finding_id"]),
    )
    heading = (
        f"{text(finding['rule_id'])} v{text(finding['rule_version'])} "
        f"[{text(finding['severity'])}]: {text(finding['title'])}"
    )
    return "".join(
        (
            f"<h3>{heading}</h3>\n",
            _table(("Item", "Value"), facts),
            f"<p>Supporting records: {len(records):,} of {finding['evidence_total']:,} "
            "shown.</p>\n",
            _table(("Time (UTC)", "Kind", "Record ID", "Summary", "Frames"), rows),
        )
    )


def _statistics(statistics: Mapping[str, Any]) -> str:
    parts = []
    if "packets" in statistics:
        totals = statistics["packets"]
        span = ""
        if totals["first_ns"] is not None:
            span = f", {time_text(totals['first_ns'])} to {time_text(totals['last_ns'])} UTC"
        line = f"{totals['packets']:,} packets, {totals['bytes']:,} bytes{span}."
        parts.append(f"<p>{text(line)}</p>\n")
    if "connections" in statistics:
        parts.append(f"<p>{statistics['connections']:,} connections.</p>\n")
    for title, key, header in (
        ("Packets by protocol", "packet_protocols", "Protocol"),
        ("Sources with most connections", "top_sources", "Address"),
        ("Destinations with most connections", "top_destinations", "Address"),
        ("Correlation links", "correlations", "Method"),
    ):
        if key in statistics:
            parts.append(f"<h3>{title}</h3>\n{_table((header, 'Count'), statistics[key])}")
    if statistics["protocol_summaries"]:
        parts.append("<h3>Protocol summaries</h3>\n" + _list(statistics["protocol_summaries"]))
    return "".join(parts)


def _analyses(analyses: Sequence[Mapping[str, Any]]) -> str:
    """One small table per run: the long values do not fit in columns."""
    if not analyses:
        return '<p class="note">None.</p>\n'
    return "".join(
        _table(
            ("Item", "Value"),
            (
                ("Engine", run["engine"]),
                ("Status", run["status"]),
                ("Used in this report", "yes" if run["used_in_report"] else "no"),
                ("Started (UTC)", run["started_at_utc"]),
                ("Finished (UTC)", run["finished_at_utc"]),
                ("Tool versions", json.dumps(run["tool_versions"], sort_keys=True)),
                ("Configuration", json.dumps(run["configuration"], sort_keys=True)),
                (
                    "File hashes before and after",
                    "match import" if run["hashes_match_import"] else "differ or missing",
                ),
                ("Error", run["error"]),
            ),
        )
        + "<br>"
        for run in analyses
    )


def _evidence(section: Mapping[str, Any]) -> str:
    integrity, detection = section["integrity"], section["detection"]
    facts = (
        ("File", section["file_name"]),
        ("Format", section["file_format"]),
        ("Size (bytes)", f"{section['file_size_bytes']:,}"),
        ("SHA-256 at import", section["sha256_at_import"]),
        ("Imported (UTC)", section["imported_at_utc"]),
        ("Integrity at report time", integrity["status"]),
        ("SHA-256 at report time", integrity["actual_sha256"]),
        ("Integrity note", integrity["message"]),
        ("Analyst notes", section["notes"]),
        ("Evidence ID", section["evidence_id"]),
    )
    if detection["state"] != "current":
        findings = '<p class="note">No detection results for the analyses used here.</p>\n'
    else:
        findings = "".join(map(_finding, section["findings"])) or (
            '<p class="note">The rules that had input reported no findings.</p>\n'
        )
    timeline = section["timeline"]
    keys = (
        "time_utc",
        "type",
        "source",
        "destination",
        "protocol",
        "seen_by",
        "correlation",
        "frame",
        "description",
    )
    headers = (
        "Time (UTC)",
        "Type",
        "Source",
        "Destination",
        "Protocol",
        "Seen by",
        "Link",
        "Frame",
        "Description",
    )
    rows = [[entry[key] for key in keys] for entry in timeline["entries"]]
    return "".join(
        (
            f"<h2>Evidence: {text(section['file_name'])}</h2>\n",
            _table(("Item", "Value"), facts),
            "<h3>Analyses</h3>\n",
            _analyses(section["analyses"]),
            "<h3>Detection</h3>\n",
            _table(
                ("Item", "Value"),
                (
                    ("State", detection["state"]),
                    ("Run (UTC)", detection["finished_at_utc"]),
                    ("Thresholds", json.dumps(detection["thresholds"], sort_keys=True)),
                ),
            ),
            "<h3>Network statistics</h3>\n",
            _statistics(section["statistics"]),
            "<h3>Detection findings</h3>\n",
            findings,
            "<h3>Timeline</h3>\n",
            f"<p>First {len(rows):,} of {timeline['total']:,} entries. The JSON report has "
            "all of them.</p>\n",
            _table(headers, rows),
        )
    )


def render(content: Mapping[str, Any], generation: Mapping[str, Any], digest: str) -> str:
    """``content`` holds, per evidence, only the previewed part of each timeline."""
    case = content["case"]
    statement = generation["analyst_summary"]
    lines = "<br>".join(map(text, statement.splitlines()))
    facts = (
        ("Case ID", case["case_id"]),
        ("Description", case["description"]),
        ("Analyst", case["analyst"]),
        ("Status", case["status"]),
        ("Created (UTC)", case["created_at_utc"]),
        ("Report generated (UTC)", generation["generated_at_utc"]),
        ("Application version", generation["application_version"]),
        ("Audit log", generation["audit_log"]),
        ("Content SHA-256", digest),
    )
    return "".join(
        (
            '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n',
            '<meta http-equiv="Content-Security-Policy" '
            "content=\"default-src 'none'; style-src 'unsafe-inline'\">\n",
            f"<title>NetForensics report: {text(case['name'])}</title>\n",
            f"<style>{_STYLE}</style></head><body>\n",
            f"<h1>Network forensics report: {text(case['name'])}</h1>\n",
            _table(("Item", "Value"), facts),
            "<h2>Executive summary</h2>\n",
            _list(content["executive_summary"]),
            f"<h3>Analyst's statement (not derived by the software)</h3>\n<p>{lines}</p>\n"
            if statement
            else "",
            "".join(map(_evidence, content["evidence"])),
            "<h2>Limitations</h2>\n",
            _list(content["limitations"]),
            "</body></html>\n",
        )
    )
