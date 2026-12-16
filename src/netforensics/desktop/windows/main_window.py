"""Main application window: navigation sidebar + stacked content views."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent, QIcon
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from netforensics import APP_NAME, __version__
from netforensics.app.bootstrap import AppContext
from netforensics.core.activity import ActivityService
from netforensics.core.analysis import AnalysisService
from netforensics.core.audit import AuditService
from netforensics.core.cases import CaseService
from netforensics.core.detection.service import DetectionService
from netforensics.core.engines.zeek import locate_zeek
from netforensics.core.evidence.service import EvidenceService
from netforensics.core.models import Case
from netforensics.core.navigation import NavigationService, Target
from netforensics.core.protocols import ProtocolService
from netforensics.core.timeline import TimelineService
from netforensics.desktop.pdf_process import PdfProcessRenderer
from netforensics.desktop.theme import ICON_PATH
from netforensics.desktop.views.audit_view import AuditView
from netforensics.desktop.views.cases_view import CasesView
from netforensics.desktop.views.connections_view import ConnectionsView
from netforensics.desktop.views.dashboard_view import DashboardView
from netforensics.desktop.views.evidence_view import EvidenceView
from netforensics.desktop.views.findings_view import FindingsView
from netforensics.desktop.views.packets_view import PacketsView
from netforensics.desktop.views.planned_view import PlannedView
from netforensics.desktop.views.protocol_view import ProtocolView
from netforensics.desktop.views.reports_view import ReportsView
from netforensics.desktop.views.settings_view import SettingsView
from netforensics.desktop.views.timeline_view import TimelineView
from netforensics.desktop.widgets.navigation import KEY_ROLE, NavigationDelegate
from netforensics.desktop.windows.geometry import initial_window_geometry
from netforensics.reporting.service import ReportService
from netforensics.storage.repositories.stats_repository import DashboardStats, StatsRepository


@dataclass(frozen=True, slots=True)
class Section:
    key: str
    title: str
    phase: int | None
    summary: str


SECTIONS: tuple[Section, ...] = (
    Section("dashboard", "Dashboard", 1, ""),
    Section("cases", "Cases", 2, "Create and manage forensic cases stored locally."),
    Section(
        "evidence",
        "Evidence Manager",
        2,
        "Import PCAP/PCAPNG files, compute SHA-256 and verify integrity.",
    ),
    Section(
        "packets",
        "Packet Explorer",
        3,
        "Browse TShark-extracted packet metadata with frame references.",
    ),
    Section(
        "connections", "Network Connections", 4, "Connections from Zeek conn.log and derived flows."
    ),
    Section("dns", "DNS Analysis", 7, "DNS queries and responses."),
    Section("http", "HTTP Analysis", 7, "HTTP request and response metadata."),
    Section("tls", "TLS Analysis", 7, "TLS handshakes, SNI and certificate metadata."),
    Section("timeline", "Timeline", 5, "Chronological, filterable view of normalized events."),
    Section(
        "findings",
        "Detection Findings",
        6,
        "Explainable rule-based findings linked to their supporting evidence.",
    ),
    Section("reports", "Reports", 8, "HTML, JSON and PDF reports."),
    Section("audit", "Audit Log", 2, "Hash-chained, tamper-evident record of actions."),
    Section("settings", "Settings", None, "Data directory, tool paths and analysis defaults."),
)


# The first section of each group in the sidebar.
_GROUPS = {"cases": "Case", "packets": "Traffic", "timeline": "Results", "audit": "Record"}


class MainWindow(QMainWindow):
    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._context = context
        self.setWindowTitle(f"{APP_NAME} {__version__}")
        geometry, minimum_size = initial_window_geometry(self.screen().availableGeometry())
        self.setMinimumSize(minimum_size)
        self.setGeometry(geometry)

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        sidebar, sidebar_layout = self._sidebar()

        self.navigation = QListWidget()
        self.navigation.setObjectName("Navigation")
        self.navigation.setItemDelegate(NavigationDelegate(_GROUPS, self.navigation))
        self.navigation.setMouseTracking(True)
        self.stack = QStackedWidget()

        views = self._create_views(context)
        for section in SECTIONS:
            item = QListWidgetItem(section.title)
            item.setData(KEY_ROLE, section.key)
            self.navigation.addItem(item)
            view = views.get(section.key)
            if view is None:
                view = PlannedView(section.title, section.phase, section.summary)
            self.stack.addWidget(view)

        self.cases_view.active_case_changed.connect(self._set_active_case)
        for view in (
            self.packets_view,
            self.connections_view,
            self.timeline_view,
            self.findings_view,
            *self.protocol_views.values(),
        ):
            view.navigation_bar.requested.connect(self.navigate)
        self.dashboard.requested.connect(self.navigate)
        self.dashboard.section_requested.connect(self.open_section)
        self.evidence_view.data_changed.connect(self.dashboard.refresh)
        self.findings_view.data_changed.connect(self.dashboard.refresh)
        self.reports_view.data_changed.connect(self.dashboard.refresh)

        sidebar_layout.addWidget(self.navigation)
        layout.addWidget(sidebar)
        layout.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.navigation.currentRowChanged.connect(self._show_section)
        self.navigation.setCurrentRow(0)

        self.statusBar().showMessage(
            f"Offline mode  ·  Data: {context.settings.data_dir}  ·  "
            f"Schema v{context.schema_version}"
        )

    def _sidebar(self) -> tuple[QWidget, QVBoxLayout]:
        """The column left of the views, with the name of the application on top."""
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        sidebar.setFixedWidth(224)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        brand = QHBoxLayout()
        brand.setContentsMargins(18, 14, 12, 8)
        brand.setSpacing(10)
        mark = QLabel()
        mark.setPixmap(QIcon(str(ICON_PATH)).pixmap(28, 28))
        header = QLabel(APP_NAME)
        header.setObjectName("NavHeader")
        brand.addWidget(mark)
        brand.addWidget(header, 1)
        sidebar_layout.addLayout(brand)
        return sidebar, sidebar_layout

    def _create_views(self, context: AppContext) -> dict[str, QWidget]:
        """Build the services and the view of every section."""
        self.cases_view = CasesView(CaseService(context.database))
        evidence = EvidenceService(context.database)
        settings = context.settings
        analysis = AnalysisService(
            context.database,
            settings.temp_dir,
            settings.tshark_path,
            zeek_factory=lambda: locate_zeek(settings.zeek_path, settings.zeek_distro),
        )
        detection = DetectionService(context.database, settings.detection)
        activity = ActivityService(context.database, evidence, detection)
        self.dashboard = DashboardView(self._load_dashboard_stats, activity.overview)
        navigation = NavigationService(context.database)
        self.evidence_view = EvidenceView(evidence, analysis, detection)
        self.findings_view = FindingsView(evidence, detection, navigation)
        self.packets_view = PacketsView(evidence, analysis, navigation)
        self.connections_view = ConnectionsView(evidence, analysis, navigation)
        timeline = TimelineService(context.database)
        self.timeline_view = TimelineView(evidence, timeline, navigation)
        protocols = ProtocolService(context.database)
        self.protocol_views = {
            key: ProtocolView(key, evidence, protocols, timeline, navigation)
            for key in ("dns", "http", "tls")
        }
        renderer = PdfProcessRenderer(settings.temp_dir)
        reports = ReportService(context.database, settings.reports_dir, renderer)
        self.reports_view = ReportsView(evidence, reports)
        self.audit_view = AuditView(AuditService(context.database))
        self.settings_view = SettingsView(settings.settings_file, context.env)
        return {
            "dashboard": self.dashboard,
            "cases": self.cases_view,
            "evidence": self.evidence_view,
            "packets": self.packets_view,
            "connections": self.connections_view,
            "timeline": self.timeline_view,
            "findings": self.findings_view,
            **self.protocol_views,
            "reports": self.reports_view,
            "audit": self.audit_view,
            "settings": self.settings_view,
        }

    def _show_section(self, row: int) -> None:
        self.stack.setCurrentIndex(row)
        # Views show data other views may have changed.
        refresh = getattr(self.stack.widget(row), "refresh", None)
        if refresh is not None:
            refresh()

    def navigate(self, target: Target) -> None:
        """Switch to the view a navigation button leads to."""
        self.open_section(target.section)
        self.stack.currentWidget().open(target)

    def open_section(self, key: str) -> None:
        self.navigation.setCurrentRow([section.key for section in SECTIONS].index(key))

    def _set_active_case(self, case: Case | None) -> None:
        self.evidence_view.set_case(case)
        self.packets_view.set_case(case)
        self.connections_view.set_case(case)
        self.timeline_view.set_case(case)
        self.findings_view.set_case(case)
        for view in self.protocol_views.values():
            view.set_case(case)
        self.reports_view.set_case(case)
        self.dashboard.set_active_case(case)

    def closeEvent(self, event: QCloseEvent) -> None:
        self.settings_view.shutdown()
        self.evidence_view.shutdown()
        self.reports_view.shutdown()
        self.audit_view.shutdown()
        self.dashboard.shutdown()
        self.timeline_view.shutdown()
        self.findings_view.shutdown()
        self.packets_view.shutdown()
        self.connections_view.shutdown()
        for view in self.protocol_views.values():
            view.shutdown()
        super().closeEvent(event)

    def _load_dashboard_stats(self) -> DashboardStats:
        with self._context.database.connection() as conn:
            return StatsRepository(conn).dashboard_stats()
