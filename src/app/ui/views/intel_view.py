"""Vista de Threat Intelligence: tabla virtualizada, filtros y detalle (F4-09).

La vista no consulta la base de datos: recibe ``IntelRecord`` ya enriquecidos
(extracción + normalización + CTI + scoring) y se limita a presentarlos. La
tabla reutiliza ``PagedTableModel``, de modo que solo materializa la página
visible. El valor mostrado puede ir *defangado* sin alterar el valor original
que se conserva para el detalle y las exportaciones.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar

from forensic_core.intel.defang import defang
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from app.models.table_models import Column, PagedTableModel, SequencePageSource
from app.ui.components.widgets import EmptyState, PageHeader, Panel
from app.ui.themes import tokens
from app.ui.themes.tokens import body, display, mono

__all__ = [
    "IntelPageSource",
    "IntelRecord",
    "IntelView",
    "render_breakdown",
]


@dataclass(frozen=True, slots=True)
class IntelRecord:
    """Indicador listo para presentación, independiente de la persistencia."""

    value: str
    ioc_type: str
    risk_score: int = 0
    confidence: float = 0.0
    classification: str | None = None
    occurrences: int = 1
    last_seen: datetime | None = None
    sources: tuple[str, ...] = ()
    breakdown: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.value:
            raise ValueError("El indicador necesita un valor.")
        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score debe estar en 0..100.")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence debe estar en 0..1.")
        if self.occurrences < 1:
            raise ValueError("occurrences debe ser >= 1.")

    @property
    def key(self) -> str:
        return f"{self.ioc_type}:{self.value}"

    @classmethod
    def from_ioc(cls, ioc: Any, **overrides: Any) -> IntelRecord:
        """Adapta un ``forensic_core.domain.ioc.IoC`` al modelo de la vista."""

        payload: dict[str, Any] = {
            "value": str(getattr(ioc, "value", "")),
            "ioc_type": str(getattr(ioc, "type", "")),
            "risk_score": int(getattr(ioc, "risk_score", 0) or 0),
            "confidence": float(getattr(ioc, "confidence", 0.0) or 0.0),
            "classification": getattr(ioc, "classification", None),
            "occurrences": max(1, int(getattr(ioc, "count", 1) or 1)),
            "last_seen": getattr(ioc, "last_seen", None),
            "sources": tuple(getattr(ioc, "sources", ()) or ()),
            "breakdown": dict(getattr(ioc, "score_breakdown", {}) or {}),
        }
        payload.update(overrides)
        return cls(**payload)

    def masked_value(self) -> str:
        return defang(self.value)

    def to_row(self, *, masked: bool) -> dict[str, object]:
        return {
            "key": self.key,
            "value": self.value,
            "display": self.masked_value() if masked else self.value,
            "ioc_type": self.ioc_type,
            "risk": self.risk_score,
            "confidence": self.confidence,
            "classification": self.classification or "sin datos",
            "occurrences": self.occurrences,
            "last_seen": (
                self.last_seen.strftime("%Y-%m-%d %H:%M")
                if isinstance(self.last_seen, datetime)
                else ""
            ),
            "sources": ", ".join(self.sources),
        }


class IntelPageSource(SequencePageSource):
    """Origen paginado con búsqueda sobre valor original y valor defangado."""

    def __init__(self, rows: Sequence[Mapping[str, object]] = ()) -> None:
        self._base_rows = list(rows)
        super().__init__(
            rows,
            search_keys=(
                "value",
                "display",
                "classification",
                "sources",
                "ioc_type",
            ),
        )

    def replace_rows(self, rows: Sequence[Mapping[str, object]]) -> None:
        self._base_rows = list(rows)
        super().replace_rows(rows)

    def filtered_by(
        self, *, ioc_type: str | None, min_risk: int, masked: bool
    ) -> list[Mapping[str, object]]:
        result: list[Mapping[str, object]] = []
        for row in self._base_rows:
            if ioc_type is not None and row.get("ioc_type") != ioc_type:
                continue
            if _to_int(row.get("risk")) < min_risk:
                continue
            result.append({**row, "display": _display_for(row, masked)})
        return result


def _display_for(row: Mapping[str, object], masked: bool) -> str:
    raw = str(row.get("value", ""))
    return defang(raw) if masked else raw


def _to_int(value: object) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return 0


def _to_float(value: object) -> float:
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return 0.0


def _format_risk(value: object) -> str:
    return f"{_to_int(value)} / 100"


def _format_confidence(value: object) -> str:
    return f"{_to_float(value):.0%}"


def render_breakdown(payload: Mapping[str, Any]) -> str:
    """Convierte el desglose del scoring en texto legible para el panel."""

    if not payload or not payload.get("components"):
        return "Sin desglose de scoring disponible."
    lines = [
        f"Score {payload.get('score', 0)}/100 · confianza "
        f"{float(payload.get('confidence', 0.0)):.0%} · modelo v{payload.get('version', '?')}"
    ]
    for component in payload.get("components", []):
        if not isinstance(component, Mapping):
            continue
        lines.append("")
        lines.append(
            f"{str(component.get('name', '?')).upper()} · "
            f"{float(component.get('points', 0.0)):.1f} pts"
        )
        for item in component.get("inputs", []) or []:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name", "?"))
            if item.get("missing"):
                lines.append(f"  · {name}: sin datos")
                continue
            lines.append(
                f"  · {name}: {float(item.get('normalized', 0.0)):.2f} "
                f"(+{float(item.get('contribution', 0.0)):.2f})"
            )
    missing = payload.get("missing") or []
    if missing:
        lines.append("")
        lines.append("Señales ausentes: " + ", ".join(str(item) for item in missing))
    return "\n".join(lines)


class IntelView(QWidget):
    """Inspector de indicadores enriquecidos con scoring explicable."""

    selection_changed = pyqtSignal(object)

    COLUMNS: ClassVar[tuple[Column, ...]] = (
        Column("display", "Indicador", formatter=str),
        Column("ioc_type", "Tipo"),
        Column(
            "risk",
            "Riesgo",
            align=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            formatter=_format_risk,
        ),
        Column(
            "confidence",
            "Confianza",
            align=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            formatter=_format_confidence,
        ),
        Column("classification", "Clasificación"),
        Column(
            "occurrences",
            "Apariciones",
            align=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
        ),
        Column("last_seen", "Última vez", sortable=False),
        Column("sources", "Fuentes", sortable=False),
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("contentArea")
        self._records: list[IntelRecord] = []
        self._by_key: dict[str, IntelRecord] = {}
        self._masked = True
        self._build_ui()

    # -- construcción ----------------------------------------------------
    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 22, 28, 20)
        layout.setSpacing(16)

        self._count = QLabel("0 INDICADORES")
        self._count.setObjectName("batchChip")
        self._count.setFixedHeight(28)
        self._count.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._count.setFont(mono(8))

        header = PageHeader(
            "Threat Intelligence",
            "Indicadores extraídos, enriquecidos y puntuados con su desglose.",
            "INICIO / INTELIGENCIA / IoCs",
        )
        header.add_action(self._count)
        layout.addWidget(header)

        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_empty())
        self._stack.addWidget(self._build_content())
        layout.addWidget(self._stack, 1)

    def _build_empty(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 6, 0, 0)
        lay.addWidget(
            EmptyState(
                "target",
                "Sin indicadores enriquecidos",
                "Ejecute la extracción y el enriquecimiento sobre un caso para "
                "ver aquí los IoCs con su riesgo explicado.",
            )
        )
        return page

    def _build_content(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        lay.addWidget(self._build_filters())

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_table_panel())
        splitter.addWidget(self._build_detail_panel())
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        lay.addWidget(splitter, 1)
        return page

    def _build_filters(self) -> QWidget:
        bar = QWidget()
        row = QHBoxLayout(bar)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar valor, tipo, fuente…")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._on_search)
        row.addWidget(self.search_input, 1)

        self.type_filter = QComboBox()
        self.type_filter.setMinimumWidth(150)
        self.type_filter.currentIndexChanged.connect(lambda _index: self._apply_filters())
        row.addWidget(self.type_filter)

        self.min_risk = QSpinBox()
        self.min_risk.setRange(0, 100)
        self.min_risk.setPrefix("Riesgo ≥ ")
        self.min_risk.setSuffix(" / 100")
        self.min_risk.valueChanged.connect(lambda _value: self._apply_filters())
        row.addWidget(self.min_risk)

        self.defang_button = QPushButton("Defang")
        self.defang_button.setCheckable(True)
        self.defang_button.setChecked(True)
        self.defang_button.setToolTip("Mostrar dominios y URLs neutralizados")
        self.defang_button.toggled.connect(self._on_defang_toggled)
        row.addWidget(self.defang_button)

        return bar

    def _build_table_panel(self) -> QWidget:
        panel = Panel("Indicadores", "tabla virtualizada")
        self._source = IntelPageSource()
        self._model = PagedTableModel(self._source, self.COLUMNS, page_size=100)

        self.table = QTableView()
        self.table.setModel(self._model)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSortingEnabled(True)
        vertical = self.table.verticalHeader()
        if vertical is not None:
            vertical.setVisible(False)
            vertical.setDefaultSectionSize(32)
        horizontal = self.table.horizontalHeader()
        if horizontal is not None:
            horizontal.setHighlightSections(False)
            horizontal.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            for index in range(1, len(self.COLUMNS)):
                horizontal.setSectionResizeMode(index, QHeaderView.ResizeMode.ResizeToContents)
        selection = self.table.selectionModel()
        if selection is not None:
            selection.selectionChanged.connect(lambda _selected, _deselected: self._on_selection())
        panel.body.addWidget(self.table, 1)
        panel.body.addLayout(self._build_pagination())
        self._model.pageChanged.connect(lambda _page: self._update_page_label())
        self._model.totalChanged.connect(lambda _total: self._update_count())
        self._update_page_label()
        return panel

    def _build_pagination(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        self._page_label = QLabel("0 de 0")
        self._page_label.setFont(mono(8))
        row.addWidget(self._page_label)
        row.addStretch()

        self.previous_button = QPushButton("Anterior")
        self.previous_button.clicked.connect(self._previous_page)
        row.addWidget(self.previous_button)

        self.next_button = QPushButton("Siguiente")
        self.next_button.clicked.connect(self._next_page)
        row.addWidget(self.next_button)
        return row

    def _build_detail_panel(self) -> QWidget:
        panel = Panel("Detalle del indicador", "desglose explicable")
        self._detail_title = QLabel("Seleccione un indicador")
        self._detail_title.setObjectName("panelTitle")
        self._detail_title.setFont(display(11))
        self._detail_title.setWordWrap(True)
        panel.body.addWidget(self._detail_title)

        self._detail_meta = QLabel("")
        self._detail_meta.setObjectName("panelMeta")
        self._detail_meta.setFont(mono(8))
        self._detail_meta.setWordWrap(True)
        panel.body.addWidget(self._detail_meta)

        self._detail_body = QLabel("")
        self._detail_body.setFont(mono(8))
        self._detail_body.setWordWrap(True)
        self._detail_body.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        panel.body.addWidget(self._detail_body, 1)

        self._detail_raw = QLabel("")
        self._detail_raw.setFont(body(8))
        self._detail_raw.setWordWrap(True)
        muted = tokens.palette()["text_2"]
        self._detail_raw.setStyleSheet(f"color: {muted};")
        panel.body.addWidget(self._detail_raw)
        return panel

    # -- API pública -----------------------------------------------------
    @property
    def records(self) -> tuple[IntelRecord, ...]:
        return tuple(self._records)

    @property
    def masked(self) -> bool:
        return self._masked

    @property
    def model(self) -> PagedTableModel:
        return self._model

    def set_indicators(self, records: Iterable[object]) -> None:
        self._records = [_coerce_record(record) for record in records]
        self._by_key = {record.key: record for record in self._records}
        self._sync_type_filter()
        self._apply_filters()
        self._stack.setCurrentIndex(1 if self._records else 0)
        self._update_count()

    def add_indicators(self, records: Iterable[object]) -> None:
        self.set_indicators([*self._records, *records])

    def set_masked(self, masked: bool) -> None:
        if masked == self._masked:
            return
        self._masked = masked
        self.defang_button.setChecked(masked)
        self._apply_filters()

    def load_batch(self, batch_id: int) -> None:
        """Carga los IoCs de un lote legacy; el scoring llega al enriquecer."""

        from app.repositories.analysis_repositories import IoCRepository

        rows = IoCRepository().get_by_batch(batch_id)
        mapping = {"IP": "ipv4", "EMAIL": "email", "URL": "url"}
        grouped: dict[tuple[str, str], int] = {}
        for row in rows:
            kind = getattr(getattr(row, "ioc_type", None), "name", "")
            ioc_type = mapping.get(kind, str(getattr(row, "ioc_type", "")).lower())
            key = (ioc_type, str(getattr(row, "value", "")))
            grouped[key] = grouped.get(key, 0) + max(1, int(getattr(row, "frequency", 1) or 1))
        self.set_indicators(
            IntelRecord(
                value=value,
                ioc_type=ioc_type,
                occurrences=count,
                sources=("ingesta",),
            )
            for (ioc_type, value), count in grouped.items()
        )

    def set_type_filter(self, ioc_type: str | None) -> None:
        if ioc_type is None:
            self.type_filter.setCurrentIndex(0)
            return
        index = self.type_filter.findData(ioc_type)
        if index >= 0:
            self.type_filter.setCurrentIndex(index)

    def set_min_risk(self, value: int) -> None:
        self.min_risk.setValue(value)

    def select_key(self, key: str) -> bool:
        for row_index, row in enumerate(self._model.rows):
            if str(row.get("key")) == key:
                self.table.selectRow(row_index)
                return True
        return False

    # -- internos --------------------------------------------------------
    def _sync_type_filter(self) -> None:
        current = self.type_filter.currentData()
        types = sorted({record.ioc_type for record in self._records})
        self.type_filter.blockSignals(True)
        self.type_filter.clear()
        self.type_filter.addItem("Todos los tipos", None)
        for ioc_type in types:
            self.type_filter.addItem(ioc_type, ioc_type)
        index = self.type_filter.findData(current)
        self.type_filter.setCurrentIndex(index if index >= 0 else 0)
        self.type_filter.blockSignals(False)

    def _apply_filters(self) -> None:
        rows = IntelPageSource(
            [record.to_row(masked=False) for record in self._records]
        ).filtered_by(
            ioc_type=self.type_filter.currentData(),
            min_risk=self.min_risk.value(),
            masked=self._masked,
        )
        self._source.replace_rows(rows)
        self._model.refresh()
        self._update_count()
        self._update_page_label()
        self._clear_detail()

    def _on_search(self, text: str) -> None:
        self._model.set_search(text)

    def _on_defang_toggled(self, checked: bool) -> None:
        self._masked = checked
        self._apply_filters()

    def _on_selection(self) -> None:
        selection = self.table.selectionModel()
        indexes = selection.selectedRows() if selection is not None else []
        if not indexes:
            self._clear_detail()
            return
        row = indexes[0].row()
        if not 0 <= row < len(self._model.rows):
            self._clear_detail()
            return
        record = self._by_key.get(str(self._model.rows[row].get("key")))
        if record is None:
            self._clear_detail()
            return
        self._show_detail(record)

    def _show_detail(self, record: IntelRecord) -> None:
        self._detail_title.setText(record.masked_value() if self._masked else record.value)
        meta = (
            f"{record.ioc_type} · riesgo {record.risk_score}/100 · "
            f"confianza {record.confidence:.0%} · {record.occurrences:,} apariciones"
        )
        if record.classification:
            meta += f" · {record.classification}"
        self._detail_meta.setText(meta)
        self._detail_body.setText(render_breakdown(record.breakdown))
        self._detail_raw.setText(
            "Valor original: "
            + record.value
            + ("\nFuentes: " + ", ".join(record.sources) if record.sources else "")
        )
        self.selection_changed.emit(record)

    def _clear_detail(self) -> None:
        self._detail_title.setText("Seleccione un indicador")
        self._detail_meta.setText("")
        self._detail_body.setText("")
        self._detail_raw.setText("")

    def _update_count(self) -> None:
        total = len(self._records)
        visible = self._model.total_rows
        if visible != total:
            self._count.setText(f"{visible:,} DE {total:,} INDICADORES")
        else:
            self._count.setText(f"{total:,} INDICADORES")

    def _update_page_label(self) -> None:
        self._page_label.setText(self._model.page_label())
        self.previous_button.setEnabled(self._model.page > 0)
        self.next_button.setEnabled(self._model.page + 1 < self._model.page_count)

    def _previous_page(self) -> None:
        self._model.previous_page()

    def _next_page(self) -> None:
        self._model.next_page()


def _coerce_record(record: object) -> IntelRecord:
    if isinstance(record, IntelRecord):
        return record
    if isinstance(record, Mapping):
        payload = {key: value for key, value in record.items() if key in _RECORD_FIELDS}
        if "risk" in record and "risk_score" not in payload:
            payload["risk_score"] = record["risk"]
        return IntelRecord(**payload)
    return IntelRecord.from_ioc(record)


_RECORD_FIELDS = frozenset(
    {
        "value",
        "ioc_type",
        "risk_score",
        "confidence",
        "classification",
        "occurrences",
        "last_seen",
        "sources",
        "breakdown",
    }
)
