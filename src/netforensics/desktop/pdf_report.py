"""Lay the HTML report out as a PDF with Qt. Safe to call from a worker thread."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QMarginsF, QRectF, QSizeF, Qt
from PySide6.QtGui import (
    QFont,
    QPageLayout,
    QPageSize,
    QPainter,
    QPdfWriter,
    QTextDocument,
    QTextOption,
)

from netforensics import APP_NAME
from netforensics.core.errors import NetForensicsError, OperationCancelled
from netforensics.core.evidence.hashing import CancelCheck, ProgressCallback

# Layout units per inch; the text stays vector whatever the value.
_DPI = 96
_FOOTER_HEIGHT = 24


def build_document(page_html: str, width: float, height: float) -> QTextDocument:
    """The report laid out for pages of the given size."""
    document = QTextDocument()
    document.setDefaultFont(QFont("Segoe UI", 9))
    # Hashes, URIs and names have no spaces; without this they leave the page.
    option = QTextOption()
    option.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
    document.setDefaultTextOption(option)
    document.setHtml(page_html)
    document.setPageSize(QSizeF(width, height))
    return document


def render_pdf(
    page_html: str,
    path: Path,
    footer: str,
    progress: ProgressCallback,
    is_cancelled: CancelCheck,
) -> None:
    """A4 landscape with a page number and ``footer`` on every page."""
    writer = QPdfWriter(str(path))
    writer.setResolution(_DPI)
    writer.setCreator(APP_NAME)
    writer.setTitle(f"{APP_NAME} report")
    writer.setPageLayout(
        QPageLayout(
            QPageSize(QPageSize.PageSizeId.A4),
            QPageLayout.Orientation.Landscape,
            QMarginsF(12, 12, 12, 12),
            QPageLayout.Unit.Millimeter,
        )
    )
    width, height = writer.width(), writer.height()
    body = height - _FOOTER_HEIGHT
    # Font sizes must be measured for the PDF, not for the screen.
    document = build_document(page_html, width, body)
    document.documentLayout().setPaintDevice(writer)
    pages = document.pageCount()

    painter = QPainter()
    if not painter.begin(writer):
        raise NetForensicsError("Cannot create the PDF file.")
    try:
        for index in range(pages):
            if is_cancelled():
                raise OperationCancelled("Report cancelled.")
            if index:
                writer.newPage()
            painter.save()
            painter.translate(0, -index * body)
            document.drawContents(painter, QRectF(0, index * body, width, body))
            painter.restore()
            painter.setFont(QFont("Segoe UI", 8))
            painter.drawText(
                QRectF(0, body, width, _FOOTER_HEIGHT),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignBottom,
                f"{footer}  ·  page {index + 1} of {pages}",
            )
            progress(index + 1, pages)
    finally:
        painter.end()
