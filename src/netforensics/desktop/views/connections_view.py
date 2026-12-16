"""Basic paged list of the connections of one Zeek run."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import Connection
from netforensics.desktop.views.run_view import PAGE_SIZE, RunView, endpoint_text, time_text


def _number(value: int | None) -> str:
    return "" if value is None else f"{value:,}"


class ConnectionsView(RunView):
    engine = "zeek"
    noun = "connections"

    def __init__(
        self,
        evidence: EvidenceService,
        analysis: AnalysisService,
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
            evidence,
            analysis,
            parent,
        )
        self._connections: dict[str, Connection] = {}
        self.refresh()

    def _count(self, run_id: str) -> int:
        return self._analysis.connection_count(run_id)

    def _rows(self, run_id: str, offset: int) -> list[tuple[str, list[str]]]:
        items = self._analysis.connection_page(run_id, offset, PAGE_SIZE)
        self._connections = {str(c.connection_id): c for c in items}
        return [
            (
                str(c.connection_id),
                [
                    time_text(c.ts_start_ns),
                    "" if c.duration_s is None else f"{c.duration_s:.6f}",
                    endpoint_text(c.src_ip, c.src_port),
                    endpoint_text(c.dst_ip, c.dst_port),
                    c.protocol or "",
                    c.service or "",
                    c.conn_state or "",
                    _number(c.orig_bytes),
                    _number(c.resp_bytes),
                ],
            )
            for c in items
        ]

    def _details(self, run_id: str, key: str) -> list[str]:
        item = self._connections.get(key)
        if item is None:
            return []
        lines = [
            f"Zeek UID {item.zeek_uid}  ·  packets out {_number(item.orig_packets)}, "
            f"in {_number(item.resp_packets)}"
        ]
        lines += [
            f"{event.event_type}: {event.description}  {event.details_json}"
            for event in self._analysis.connection_events(item.connection_id)
        ]
        return lines
