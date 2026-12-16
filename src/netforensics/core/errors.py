"""Errors whose messages are meant to be shown to the user."""

from __future__ import annotations


class NetForensicsError(Exception):
    """Base class for expected, user-facing failures."""


class ValidationError(NetForensicsError):
    """User input or an operation is not acceptable."""


class NotFoundError(NetForensicsError):
    """A referenced case or evidence item does not exist."""


class EvidenceError(NetForensicsError):
    """A file cannot be used as evidence."""


class UnsupportedFormatError(EvidenceError):
    """The file is not a capture format NetForensics supports."""


class MalformedCaptureError(EvidenceError):
    """The capture header is truncated or inconsistent."""


class DuplicateEvidenceError(EvidenceError):
    """The same content is already registered in the case."""


class FileChangedError(EvidenceError):
    """The file changed while it was being read."""


class ToolError(NetForensicsError):
    """An external analysis tool is missing, unusable or failed."""


class OperationCancelled(NetForensicsError):
    """The user cancelled a long-running operation."""
