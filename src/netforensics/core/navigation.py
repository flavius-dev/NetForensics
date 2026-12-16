"""Where one record leads: its connections, frames and findings."""

from __future__ import annotations

from dataclasses import dataclass

from netforensics.core.filters import RecordFilter
from netforensics.storage.database import Database
from netforensics.storage.repositories.navigation_repository import NavigationRepository

MAX_FRAMES = 500


@dataclass(frozen=True, slots=True)
class Target:
    """A destination view and the records it should show."""

    section: str
    """``packets``, ``connections`` or ``findings``."""
    button: str
    label: str
    """Tells the analyst what is shown, and how it was matched if inferred."""
    evidence_id: str
    run_id: str | None = None
    filters: RecordFilter | None = None
    finding_ids: tuple[str, ...] = ()


def _frames_target(evidence_id: str, frames: list[tuple[int, str]], label: str) -> Target | None:
    if not frames:
        return None
    run_id = frames[0][1]
    numbers = tuple(frame for frame, run in frames if run == run_id)[:MAX_FRAMES]
    button = "Show packet" if len(numbers) == 1 else "Show packets"
    return Target("packets", button, label, evidence_id, run_id, RecordFilter(frames=numbers))


def _connections_target(
    repository: NavigationRepository, evidence_id: str, ids: list[int], label: str
) -> Target | None:
    if not ids:
        return None
    row = repository.connection(ids[0])
    if row is None:
        return None
    button = "Show connection" if len(ids) == 1 else "Show connections"
    return Target(
        "connections",
        button,
        label,
        evidence_id,
        row["run_id"],
        RecordFilter(ids=tuple(ids)),
    )


class NavigationService:
    def __init__(self, database: Database) -> None:
        self._database = database

    def from_row(self, key: str) -> list[Target]:
        """Targets for a timeline or protocol row key (event, ``c:`` or ``f:``)."""
        if key.startswith("c:"):
            connection_id = int(key[2:])
            return self._from_connection(connection_id, include_connection=True)
        if key.startswith("f:"):
            finding_id = key[2:]
            targets = self.from_finding(finding_id)
            with self._database.connection() as conn:
                row = NavigationRepository(conn).finding(finding_id)
            if row is not None:
                targets.insert(
                    0,
                    Target(
                        "findings",
                        "Show finding",
                        row["title"],
                        row["evidence_id"],
                        finding_ids=(finding_id,),
                    ),
                )
            return targets
        with self._database.connection() as conn:
            repository = NavigationRepository(conn)
            event = repository.event(key)
            if event is None:
                return []
            evidence_id = event["evidence_id"]
            connections = _connections_target(
                repository,
                evidence_id,
                repository.connections_of_event(key),
                "connection of the selected record",
            )
            if event["frame_number"] is not None:
                frames = _frames_target(
                    evidence_id,
                    [(event["frame_number"], event["run_id"])],
                    f"frame {event['frame_number']}",
                )
            else:
                frames = _frames_target(
                    evidence_id,
                    repository.frames_linked_to_record(key, MAX_FRAMES),
                    "frames correlated to the selected Zeek record",
                )
        return [t for t in (connections, frames) if t is not None]

    def from_connection(self, connection_id: int) -> list[Target]:
        return self._from_connection(connection_id, include_connection=False)

    def _from_connection(self, connection_id: int, include_connection: bool) -> list[Target]:
        with self._database.connection() as conn:
            repository = NavigationRepository(conn)
            row = repository.connection(connection_id)
            if row is None:
                return []
            evidence_id = row["evidence_id"]
            targets = []
            name = f"{row['src_ip']}:{row['src_port']} -> {row['dst_ip']}:{row['dst_port']}"
            if include_connection:
                targets.append(
                    _connections_target(
                        repository, evidence_id, [connection_id], f"connection {name}"
                    )
                )
            tshark = repository.latest_run(evidence_id, "tshark")
            if tshark and row["src_ip"] is not None:
                start = row["ts_start_ns"] - 1000
                end = row["ts_start_ns"] + int((row["duration_s"] or 0) * 1e9) + 1000
                how = "matched by endpoints and time"
                if repository.overlapping_connections(row, start, end):
                    how = "AMBIGUOUS: other connections share these endpoints at that time"
                ends = (row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"])
                targets.append(
                    Target(
                        "packets",
                        "Show packets",
                        f"packets of connection {name} ({how})",
                        evidence_id,
                        tshark,
                        RecordFilter(endpoints=(*ends, start, end)),
                    )
                )
        return [t for t in targets if t is not None]

    def from_packet(self, run_id: str, evidence_id: str, frame_number: int) -> list[Target]:
        with self._database.connection() as conn:
            found = NavigationRepository(conn).findings_of_packet(run_id, frame_number)
        if not found:
            return []
        button = f"Show findings ({len(found)})"
        label = f"findings that include frame {frame_number}"
        return [Target("findings", button, label, evidence_id, finding_ids=tuple(found))]

    def from_finding(self, finding_id: str) -> list[Target]:
        with self._database.connection() as conn:
            repository = NavigationRepository(conn)
            row = repository.finding(finding_id)
            if row is None:
                return []
            targets: list[Target | None] = []
            linked = f"records linked to: {row['title']}"
            if repository.has_connection_evidence(finding_id):
                targets.append(
                    Target(
                        "connections",
                        "Show connections",
                        linked,
                        row["evidence_id"],
                        row["run_id"],
                        RecordFilter(finding_id=finding_id),
                    )
                )
            frames = repository.frames_of_finding(finding_id)
            if len(frames) > MAX_FRAMES:
                linked += f" (first {MAX_FRAMES} frames of {len(frames):,})"
            targets.append(_frames_target(row["evidence_id"], frames, linked))
        return [t for t in targets if t is not None]
