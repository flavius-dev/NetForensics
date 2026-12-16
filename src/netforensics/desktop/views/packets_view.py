"""Basic paged list of the packets of one TShark run."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from netforensics.core.analysis import AnalysisService
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import Packet
from netforensics.desktop.views.run_view import PAGE_SIZE, RunView, endpoint_text, time_text


class PacketsView(RunView):
    engine = "tshark"
    noun = "packets"

    def __init__(
        self,
        evidence: EvidenceService,
        analysis: AnalysisService,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(
            "Packet Explorer",
            "Frame metadata reported by TShark for the active case. Times are UTC. "
            "Payloads are not stored and URL parameter values are masked. "
            "Filtering arrives in a later phase.",
            ["Frame", "Time (UTC)", "Source", "Destination", "Protocol", "Length", "Info"],
            evidence,
            analysis,
            parent,
        )
        self._packets: dict[str, Packet] = {}
        self.refresh()

    def _count(self, run_id: str) -> int:
        return self._analysis.packet_count(run_id)

    def _rows(self, run_id: str, offset: int) -> list[tuple[str, list[str]]]:
        # Frames are stored from 1 without gaps, so the offset gives the first frame.
        packets = self._analysis.packet_page(run_id, offset + 1, PAGE_SIZE)
        self._packets = {str(p.frame_number): p for p in packets}
        return [
            (
                str(p.frame_number),
                [
                    str(p.frame_number),
                    time_text(p.ts_ns),
                    endpoint_text(p.src_ip, p.src_port),
                    endpoint_text(p.dst_ip, p.dst_port),
                    p.protocol or "",
                    "" if p.frame_length is None else str(p.frame_length),
                    p.info or "",
                ],
            )
            for p in packets
        ]

    def _details(self, run_id: str, key: str) -> list[str]:
        packet = self._packets.get(key)
        if packet is None:
            return []
        lines = [
            f"Frame {packet.frame_number}  ·  epoch {packet.ts_original}"
            + (f"  ·  TCP flags {packet.tcp_flags}" if packet.tcp_flags else "")
        ]
        lines += [
            f"{event.event_type}: {event.description}  {event.details_json}"
            for event in self._analysis.frame_events(run_id, packet.frame_number)
        ]
        return lines
