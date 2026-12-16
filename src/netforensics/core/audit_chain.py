"""Hash chain of the audit log (pure functions, no storage).

Each entry hash is SHA-256 over a canonical JSON array of the format tag, entry
ID, timestamp, action, entity type, entity ID, the stored details text and the
previous entry hash.

The chain is tamper-EVIDENT, not tamper-proof: whoever can write the database
file can recompute the whole chain, and removing the newest entries leaves a
shorter chain that is still consistent. Both are only detectable by comparing
with a head hash recorded outside the application.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass

from netforensics.core.models import AuditEntry

GENESIS_HASH = "0" * 64
_FORMAT_TAG = "netforensics-audit-v1"


def compute_entry_hash(
    entry_id: int,
    ts_utc: str,
    action: str,
    entity_type: str | None,
    entity_id: str | None,
    details_json: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        [_FORMAT_TAG, entry_id, ts_utc, action, entity_type, entity_id, details_json, prev_hash],
        ensure_ascii=True,
        separators=(",", ":"),
        default=repr,  # A tampered column type must produce a mismatch, not a crash.
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class ChainVerification:
    ok: bool
    entries_checked: int
    head_hash: str
    """Hash of the last entry that verified (``GENESIS_HASH`` for an empty log)."""
    broken_entry_id: int | None = None
    reason: str | None = None


def verify_chain(entries: Iterable[AuditEntry]) -> ChainVerification:
    """Check entries given in ascending ``entry_id`` order; stops at the first break."""
    head = GENESIS_HASH
    checked = 0
    for entry in entries:
        reason = None
        if entry.entry_id != checked + 1:
            reason = f"expected entry {checked + 1}, found {entry.entry_id} (removed or reordered)"
        elif entry.prev_hash != head:
            reason = "previous-hash link does not match the preceding entry"
        elif entry.entry_hash != compute_entry_hash(
            entry.entry_id,
            entry.ts_utc,
            entry.action,
            entry.entity_type,
            entry.entity_id,
            entry.details_json,
            entry.prev_hash,
        ):
            reason = "entry content does not match its hash"
        if reason:
            return ChainVerification(False, checked, head, entry.entry_id, reason)
        head = entry.entry_hash
        checked += 1
    return ChainVerification(True, checked, head)
