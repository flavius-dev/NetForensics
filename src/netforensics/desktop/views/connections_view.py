"""Basic paged list of the connections of one Zeek run."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.formatting import endpoint_text, time_text
from netforensics.core.models import AnalysisRun, Connection
from netforensics.core.navigation import NavigationService, Target
from netforensics.desktop.views.run_view import PAGE_SIZE, RunView


def _number(value: int | None) -> str:
    return "" if value is None else f"{value:,}"


class ConnectionsView(RunView):
    engine = "zeek"
    noun = "connections"

    def __init__(
        self,
        evidence: EvidenceService,
        analysis: AnalysisService,
        navigation: NavigationService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            "Network Connections",
            "Connections summarized by Zeek for the active case. These are derived "
            "records, not tied to individual frames. Times are UTC; bytes are payload "
            "bytes as counted by Zeek.",
            [
                "Start (UTC)",
                "Duration (s)",
                "Source",
                "Destination",
                "Protocol",
                "Service",
                "State",
                "Bytes out",
                "Bytes in",
            ],
            [
                ("ip", "IP", "either side"),
                ("port", "Port", "either side"),
                ("protocol", "Protocol", "tcp, udp"),
                ("service", "Service", "http, dns"),
                ("state", "State", "SF, S0, REJ"),
                ("start", "From", "YYYY-MM-DD HH:MM:SS"),
                ("end", "To", "YYYY-MM-DD HH:MM:SS"),
            ],
            evidence,
            analysis,
            navigation,
            parent,
        )
        self.refresh()

    def _count(self, run_id: str, filters: RecordFilter) -> int:
        return self._analysis.connection_count(run_id, filters)

    def _fetch(self, run_id: str, filters: RecordFilter, offset: int) -> list[Connection]:
        return self._analysis.connection_page(run_id, filters, offset, PAGE_SIZE)

    def _row(self, c: Connection) -> tuple[str, list[str]]:
        return str(c.connection_id), [
            time_text(c.ts_start_ns),
            "" if c.duration_s is None else f"{c.duration_s:.6f}",
            endpoint_text(c.src_ip, c.src_port),
            endpoint_text(c.dst_ip, c.dst_port),
            c.protocol or "",
            c.service or "",
            c.conn_state or "",
            _number(c.orig_bytes),
            _number(c.resp_bytes),
        ]

    def _targets(self, run: AnalysisRun, key: str) -> list[Target]:
        return self._navigation.from_connection(int(key))

    def _details(self, run_id: str, key: str) -> list[str]:
        item = self._records[key]
        lines = [
            f"Zeek UID {item.zeek_uid}  ·  packets out {_number(item.orig_packets)}, "
            f"in {_number(item.resp_packets)}"
        ]
        lines += [
            f"{event.event_type}: {event.description}  {event.details_json}"
            for event in self._analysis.connection_events(item.connection_id)
        ]
        return lines
