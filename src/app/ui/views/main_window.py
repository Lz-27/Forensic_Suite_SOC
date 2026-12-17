"""
Forensic Suite SOC — Ventana Principal
========================================
Contenedor maestro: cabecera de instrumento, navegación agrupada y pila de
vistas. El estado del lote vive en la cabecera y en la barra de estado.
"""

from __future__ import annotations

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QVBoxLayout,
    QWidget,
)

from app.core.constants import Theme
from app.core.logger import get_logger
from app.models.user import SessionModel
from app.repositories.user_repository import AppSettingsRepository
from app.ui.components.icons import icon
from app.ui.components.widgets import make_icon_button, set_button_icon
from app.ui.dialogs.dialogs import ExportDialog, FileDetailDialog
from app.ui.themes import tokens
from app.ui.themes.theme_manager import THEME_ICONS, THEME_LABELS, ThemeManager
from app.ui.themes.tokens import body, display, micro, mono
from app.ui.views.dashboard_view import DashboardView
from app.ui.views.intel_view import IntelView
from app.ui.views.module_views import (
    AboutView,
    AlertsView,
    IntegrityView,
    InventoryView,
    IoCView,
)
from app.ui.views.scanner_view import ScannerView

logger = get_logger("ui.main_window")


class MainWindow(QMainWindow):
    """Ventana principal de la aplicación SOC Forensic Suite."""

    logout_requested = pyqtSignal()

    PAGE_DASHBOARD = 0
    PAGE_SCANNER = 1
    PAGE_INVENTORY = 2
    PAGE_IOC = 3
    PAGE_INTEL = 4
    PAGE_ALERTS = 5
    PAGE_INTEGRITY = 6
    PAGE_ABOUT = 7

    SIDEBAR_WIDE = 250
    SIDEBAR_NARROW = 76

    def __init__(self, session: SessionModel, parent=None):
        super().__init__(parent)
        self.session = session
        self._current_batch_id: int | None = None
        self._sidebar_expanded = True
        self._settings_repo = AppSettingsRepository()

        saved_theme = self._settings_repo.get("theme", "dark")
        try:
            ThemeManager.apply(Theme(saved_theme))
        except Exception:
            ThemeManager.apply(Theme.DARK)

        self.setWindowTitle(f"Forensic Suite SOC — {session.username} [{session.role.value}]")
        self.setMinimumSize(1280, 800)
        self._build_ui()
        self._nav_to(self.PAGE_DASHBOARD)

    # ── Construcción ─────────────────────────────────────────────────────────
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._build_header())

        body = QWidget()
        body.setObjectName("contentArea")
        body_layout = QHBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)
        body_layout.addWidget(self._build_sidebar())
        body_layout.addWidget(self._build_content_stack(), 1)
        root.addWidget(body, 1)

        self._build_status_bar()

    def _build_header(self) -> QWidget:
        colors = tokens.palette()
        header = QWidget()
        header.setObjectName("headerWidget")
        header.setFixedHeight(64)
        h = QHBoxLayout(header)
        h.setContentsMargins(14, 0, 14, 0)
        h.setSpacing(10)

        self._toggle_btn = make_icon_button("chevron_left", "Colapsar navegación", 34, 17)
        self._toggle_btn.clicked.connect(self._toggle_sidebar)
        h.addWidget(self._toggle_btn)

        self._logo_lbl = QLabel()
        self._logo_lbl.setPixmap(icon("logo", colors["accent"], 26).pixmap(26, 26))
        h.addWidget(self._logo_lbl)
        h.addSpacing(2)

        brand = QVBoxLayout()
        brand.setSpacing(0)
        title = QLabel("FORENSIC SUITE")
        title.setObjectName("appTitle")
        title.setFont(display(12, QFont.Weight.DemiBold, 1.1))
        sub = QLabel("SOC  ·  ESTACIÓN FORENSE")
        sub.setObjectName("appSubtitle")
        sub.setFont(micro(7, QFont.Weight.DemiBold, 1.4))
        brand.addWidget(title)
        brand.addWidget(sub)
        h.addLayout(brand)

        h.addStretch()

        self._batch_chip = QLabel("SIN LOTE ACTIVO")
        self._batch_chip.setObjectName("batchChip")
        self._batch_chip.setFont(mono(8))
        self._batch_chip.setFixedHeight(28)
        self._batch_chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._batch_chip.setProperty("active", False)
        h.addWidget(self._batch_chip)

        if self.session.can_export:
            self._export_btn = QPushButton("Exportar")
            self._export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self._export_btn.setFixedHeight(34)
            self._export_btn.setFont(display(9, QFont.Weight.DemiBold, 0.3))
            set_button_icon(self._export_btn, "export", 16)
            self._export_btn.clicked.connect(self._open_export)
            h.addWidget(self._export_btn)

        self._theme_btn = QPushButton(THEME_LABELS[ThemeManager.current()])
        self._theme_btn.setObjectName("ghostBtn")
        self._theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._theme_btn.setFixedHeight(34)
        self._theme_btn.setToolTip("Cambiar paleta visual")
        self._theme_btn.setFont(display(9, QFont.Weight.DemiBold, 0.3))
        set_button_icon(self._theme_btn, THEME_ICONS[ThemeManager.current()], 16)
        self._theme_btn.clicked.connect(self._cycle_theme)
        h.addWidget(self._theme_btn)

        divider = QFrame()
        divider.setObjectName("headerDivider")
        divider.setFixedHeight(26)
        h.addWidget(divider)

        self._user_badge = QFrame()
        self._user_badge.setObjectName("userBadge")
        self._user_badge.setFixedHeight(40)
        ub = QHBoxLayout(self._user_badge)
        ub.setContentsMargins(9, 4, 10, 4)
        ub.setSpacing(8)

        self._user_icon = QLabel()
        self._user_icon.setPixmap(icon("user", tokens.palette()["text_2"], 16).pixmap(16, 16))
        ub.addWidget(self._user_icon)

        user_col = QVBoxLayout()
        user_col.setSpacing(0)
        user_name = QLabel(self.session.username)
        user_name.setFont(display(9, QFont.Weight.DemiBold, 0.2))
        role = QLabel(self.session.role.value.upper())
        role.setObjectName("userRole")
        role.setFont(mono(7))
        user_col.addWidget(user_name)
        user_col.addWidget(role)
        ub.addLayout(user_col)
        h.addWidget(self._user_badge)

        self._logout_btn = make_icon_button(
            "logout",
            f"Cerrar sesión de {self.session.username}",
            34,
            17,
            tokens.palette()["danger"],
        )
        self._logout_btn.clicked.connect(self._on_logout)
        h.addWidget(self._logout_btn)

        return header

    def _build_sidebar(self) -> QWidget:
        self._sidebar = QWidget()
        self._sidebar.setObjectName("sidebarWidget")
        self._sidebar.setFixedWidth(self.SIDEBAR_WIDE)
        sb = QVBoxLayout(self._sidebar)
        sb.setContentsMargins(0, 14, 0, 14)
        sb.setSpacing(1)

        menu = [
            (
                "OPERACIÓN",
                [
                    ("dashboard", "Dashboard", self.PAGE_DASHBOARD),
                    ("scan", "Escaneo", self.PAGE_SCANNER),
                    ("alert", "Alertas SIEM", self.PAGE_ALERTS),
                ],
            ),
            (
                "EVIDENCIA",
                [
                    ("folder", "Inventario", self.PAGE_INVENTORY),
                    ("target", "IoCs", self.PAGE_IOC),
                    ("hash", "Threat Intel", self.PAGE_INTEL),
                    ("shield", "Integridad", self.PAGE_INTEGRITY),
                ],
            ),
            (
                "SISTEMA",
                [
                    ("info", "Más información", self.PAGE_ABOUT),
                ],
            ),
        ]

        self._nav_buttons: list[QPushButton] = []
        self._section_labels: list[QLabel] = []
        self._nav_meta: dict[QPushButton, tuple[str, str]] = {}

        for section, items in menu:
            label = QLabel(section)
            label.setObjectName("navSectionLabel")
            label.setFont(micro(7, QFont.Weight.DemiBold, 1.5))
            label.setContentsMargins(18, 14, 0, 5)
            sb.addWidget(label)
            self._section_labels.append(label)

            for icon_name, text, page in items:
                btn = QPushButton(f" {text}")
                btn.setObjectName("sidebarNavBtn")
                btn.setMinimumHeight(40)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setProperty("pageIdx", page)
                btn.setProperty("iconName", icon_name)
                btn.setProperty("collapsed", False)
                btn.setIconSize(QSize(18, 18))
                btn.setIcon(icon(icon_name, tokens.palette()["text_2"], 18))
                btn.setToolTip(text)
                btn.clicked.connect(lambda _checked, p=page: self._nav_to(p))
                self._nav_buttons.append(btn)
                self._nav_meta[btn] = (icon_name, text)
                sb.addWidget(btn)

        sb.addStretch()

        # Pie: estado de sesión / lote.
        self._sidebar_footer = QFrame()
        self._sidebar_footer.setObjectName("sidebarFooter")
        foot = QVBoxLayout(self._sidebar_footer)
        foot.setContentsMargins(11, 9, 11, 9)
        foot.setSpacing(4)

        row1 = QHBoxLayout()
        row1.setSpacing(6)
        dot = QLabel("●")
        dot.setObjectName("accentText")
        dot.setFont(body(8))
        row1.addWidget(dot)
        conn = QLabel("SESIÓN ACTIVA")
        conn.setObjectName("sidebarFooterLabel")
        conn.setFont(micro(6, QFont.Weight.DemiBold, 1.2))
        row1.addWidget(conn)
        row1.addStretch()
        self._footer_session = QLabel(self.session.session_id or "—")
        self._footer_session.setObjectName("sidebarFooterValue")
        self._footer_session.setFont(mono(7))
        row1.addWidget(self._footer_session)
        foot.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(6)
        batch_cap = QLabel("LOTE")
        batch_cap.setObjectName("sidebarFooterLabel")
        batch_cap.setFont(micro(6, QFont.Weight.DemiBold, 1.2))
        row2.addWidget(batch_cap)
        row2.addStretch()
        self._footer_batch = QLabel("—")
        self._footer_batch.setObjectName("sidebarFooterValue")
        self._footer_batch.setFont(mono(7))
        row2.addWidget(self._footer_batch)
        foot.addLayout(row2)

        sb.addWidget(self._sidebar_footer)
        return self._sidebar

    def _build_content_stack(self) -> QStackedWidget:
        self._stack = QStackedWidget()
        self._stack.setObjectName("contentArea")

        self._dashboard = DashboardView()
        self._dashboard.scan_requested.connect(lambda: self._nav_to(self.PAGE_SCANNER))
        self._stack.addWidget(self._dashboard)

        self._scanner = ScannerView(self.session.user_id)
        self._scanner.scan_completed.connect(self._on_scan_completed)
        self._stack.addWidget(self._scanner)

        self._inventory = InventoryView()
        self._inventory.file_selected.connect(self._open_file_detail)
        self._stack.addWidget(self._inventory)

        self._ioc = IoCView()
        self._stack.addWidget(self._ioc)

        self._intel = IntelView()
        self._stack.addWidget(self._intel)

        self._alerts = AlertsView()
        self._stack.addWidget(self._alerts)

        self._integrity = IntegrityView()
        self._stack.addWidget(self._integrity)

        self._about = AboutView()
        self._stack.addWidget(self._about)

        return self._stack

    def _build_status_bar(self) -> None:
        self._status = QStatusBar()
        self._status.setSizeGripEnabled(False)

        self._status_conn = QLabel(f"CONECTADO  ·  {self.session.username}")
        self._status_conn.setFont(mono(7))
        self._status_batch = QLabel("SIN LOTE")
        self._status_batch.setObjectName("statusBatch")
        self._status_batch.setFont(mono(7))

        self._status.addPermanentWidget(self._status_conn)
        self._status.addPermanentWidget(self._status_batch)
        self._status.showMessage("Listo. Seleccione un módulo para comenzar.")
        self.setStatusBar(self._status)

    # ── Navegación ───────────────────────────────────────────────────────────
    def _nav_to(self, page_idx: int) -> None:
        self._stack.setCurrentIndex(page_idx)
        colors = tokens.palette()
        for btn in self._nav_buttons:
            active = btn.property("pageIdx") == page_idx
            btn.setProperty("active", active)
            icon_name = btn.property("iconName")
            btn.setIcon(icon(icon_name, colors["accent"] if active else colors["text_2"], 18))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def _toggle_sidebar(self) -> None:
        self._sidebar_expanded = not self._sidebar_expanded
        self._sidebar.setFixedWidth(
            self.SIDEBAR_WIDE if self._sidebar_expanded else self.SIDEBAR_NARROW
        )
        colors = tokens.palette()

        for label in self._section_labels:
            label.setVisible(self._sidebar_expanded)

        for btn in self._nav_buttons:
            icon_name, text = self._nav_meta[btn]
            btn.setProperty("collapsed", not self._sidebar_expanded)
            if self._sidebar_expanded:
                btn.setText(f" {text}")
                btn.setToolTip(text)
            else:
                btn.setText("")
                btn.setToolTip(text)
            active = bool(btn.property("active"))
            btn.setIcon(icon(icon_name, colors["accent"] if active else colors["text_2"], 18))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

        self._sidebar_footer.setVisible(self._sidebar_expanded)
        self._toggle_btn.setIcon(
            icon(
                "chevron_left" if self._sidebar_expanded else "chevron_right",
                colors["text_2"],
                17,
            )
        )
        self._toggle_btn.setToolTip(
            "Colapsar navegación" if self._sidebar_expanded else "Expandir navegación"
        )

    # ── Tema ─────────────────────────────────────────────────────────────────
    def _cycle_theme(self) -> None:
        next_theme = ThemeManager.cycle_next()
        ThemeManager.apply(next_theme)
        self._theme_btn.setText(THEME_LABELS[next_theme])
        set_button_icon(self._theme_btn, THEME_ICONS[next_theme], 16)
        self._settings_repo.set("theme", next_theme.value)
        self._refresh_theme_visuals()
        self._dashboard.refresh_theme()
        logger.info(f"Tema cambiado a: {next_theme.value}")

    def _refresh_theme_visuals(self) -> None:
        colors = tokens.palette()
        self._logo_lbl.setPixmap(icon("logo", colors["accent"], 26).pixmap(26, 26))
        self._user_icon.setPixmap(icon("user", colors["text_2"], 16).pixmap(16, 16))
        self._logout_btn.setIcon(icon("logout", colors["danger"], 17))
        if hasattr(self, "_export_btn"):
            set_button_icon(self._export_btn, "export", 16)
        # Re-tintar navegación conservando el estado activo.
        current = self._stack.currentIndex()
        self._nav_to(current)
        # Los datos de tabla guardan colores por celda: recargarlos si hay lote.
        if self._current_batch_id:
            for view in (
                self._inventory,
                self._ioc,
                self._intel,
                self._alerts,
                self._integrity,
            ):
                view.load_batch(self._current_batch_id)

    # ── Eventos ──────────────────────────────────────────────────────────────
    def _on_scan_completed(self, batch_id: int) -> None:
        self._current_batch_id = batch_id
        self._batch_chip.setText(f"LOTE #{batch_id}")
        self._batch_chip.setProperty("active", True)
        self._batch_chip.style().unpolish(self._batch_chip)
        self._batch_chip.style().polish(self._batch_chip)
        self._footer_batch.setText(f"#{batch_id}")
        self._status_batch.setText(f"LOTE #{batch_id}  ·  CARGADO")

        self._dashboard.update_data(batch_id)
        self._inventory.load_batch(batch_id)
        self._ioc.load_batch(batch_id)
        self._intel.load_batch(batch_id)
        self._alerts.load_batch(batch_id)
        self._integrity.load_batch(batch_id)
        self._status.showMessage(f"Lote #{batch_id} cargado. Todos los módulos actualizados.", 8000)
        self._nav_to(self.PAGE_DASHBOARD)

    def _open_export(self) -> None:
        if not self._current_batch_id:
            self._status.showMessage("Ejecute un análisis antes de exportar.", 5000)
            return
        ExportDialog(self._current_batch_id, self).exec()

    def _open_file_detail(self, file_id: int) -> None:
        if not self._current_batch_id:
            return
        FileDetailDialog(file_id, self._current_batch_id, self).exec()

    def _on_logout(self) -> None:
        self.logout_requested.emit()
        self.close()
