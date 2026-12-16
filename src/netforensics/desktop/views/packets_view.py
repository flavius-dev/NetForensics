"""Basic paged list of the packets of one TShark run."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.filters import RecordFilter
from netforensics.core.formatting import endpoint_text, time_text
from netforensics.core.models import AnalysisRun, Packet
from netforensics.core.navigation import NavigationService, Target
from netforensics.desktop.views.run_view import PAGE_SIZE, RunView


class PacketsView(RunView):
    engine = "tshark"
    noun = "packets"

    def __init__(
        self,
        evidence: EvidenceService,
        analysis: AnalysisService,
        navigation: NavigationService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            "Packet Explorer",
            "Frame metadata reported by TShark for the active case. Times are UTC. "
            "Payloads are not stored and URL parameter values are masked.",
            ["Frame", "Time (UTC)", "Source", "Destination", "Protocol", "Length", "Info"],
            [
                ("frame", "Frame", ""),
                ("ip", "IP", "either side"),
                ("port", "Port", "either side"),
                ("protocol", "Protocol", "tcp, dns…"),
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
        return self._analysis.packet_count(run_id, filters)

    def _fetch(self, run_id: str, filters: RecordFilter, offset: int) -> list[Packet]:
        return self._analysis.packet_page(run_id, filters, offset, PAGE_SIZE)

    def _row(self, p: Packet) -> tuple[str, list[str]]:
        return str(p.frame_number), [
            str(p.frame_number),
            time_text(p.ts_ns),
            endpoint_text(p.src_ip, p.src_port),
            endpoint_text(p.dst_ip, p.dst_port),
            p.protocol or "",
            "" if p.frame_length is None else str(p.frame_length),
            p.info or "",
        ]

    def _targets(self, run: AnalysisRun, key: str) -> list[Target]:
        return self._navigation.from_packet(run.run_id, run.evidence_id, int(key))

    def _details(self, run_id: str, key: str) -> list[str]:
        packet = self._records[key]
        lines = [
            f"Frame {packet.frame_number}  ·  epoch {packet.ts_original}"
            + (f"  ·  TCP flags {packet.tcp_flags}" if packet.tcp_flags else "")
        ]
        if packet.protocols:
            lines.append(f"Protocol layers: {packet.protocols.replace(':', ' > ')}")
        lines += [
            f"{event.event_type}: {event.description}  {event.details_json}"
            for event in self._analysis.frame_events(run_id, packet.frame_number)
        ]
        return lines
