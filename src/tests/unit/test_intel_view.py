"""F4-09: vista de Threat Intelligence, filtros, defang y detalle."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from app.ui.views.intel_view import (
    IntelRecord,
    IntelView,
    render_breakdown,
)
from forensic_core.intel.scoring import RiskScorer
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication

pytestmark = pytest.mark.ui

NOW = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def qt_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["forensic-suite-tests"])
    return app


def _record(
    value: str = "http://evil.example.com/a",
    *,
    ioc_type: str = "url",
    risk: int = 87,
    occurrences: int = 3,
    breakdown: dict[str, Any] | None = None,
) -> IntelRecord:
    return IntelRecord(
        value=value,
        ioc_type=ioc_type,
        risk_score=risk,
        confidence=0.9,
        classification="malicious",
        occurrences=occurrences,
        last_seen=NOW,
        sources=("virustotal", "otx"),
        breakdown=breakdown or {},
    )


def _breakdown() -> dict[str, Any]:
    assessment = RiskScorer().score(
        {
            "vt_positives": 8,
            "abuse_confidence": 80,
            "greynoise_classification": "malicious",
            "event_count": 25,
            "max_alert_severity": "high",
            "is_tor": True,
            "is_cloud": False,
            "asn_reputation": 0.5,
        }
    )
    return assessment.to_dict()


def test_record_validates_and_masks() -> None:
    record = _record()

    assert record.key == "url:http://evil.example.com/a"
    assert record.masked_value() == "hxxp://evil[.]example[.]com/a"
    assert record.to_row(masked=True)["display"] == "hxxp://evil[.]example[.]com/a"
    assert record.to_row(masked=False)["display"] == "http://evil.example.com/a"

    with pytest.raises(ValueError):
        IntelRecord(value="x", ioc_type="url", risk_score=101)
    with pytest.raises(ValueError):
        IntelRecord(value="x", ioc_type="url", confidence=1.5)
    with pytest.raises(ValueError):
        IntelRecord(value="x", ioc_type="url", occurrences=0)


def test_record_from_ioc_and_mapping(qt_app: QApplication) -> None:
    ioc = SimpleNamespace(
        value="8.8.8.8",
        type="ipv4",
        risk_score=42,
        confidence=0.5,
        classification="suspicious",
        count=7,
        last_seen=NOW,
        sources=["greynoise"],
        score_breakdown={"score": 42},
    )

    record = IntelRecord.from_ioc(ioc)
    view = IntelView()
    view.set_indicators([ioc])

    assert record.value == "8.8.8.8"
    assert record.occurrences == 7
    assert view.records[0].risk_score == 42
    assert view.model.total_rows == 1

    view.set_indicators([record.to_row(masked=False)])
    assert view.records[0].value == "8.8.8.8"


def test_empty_state_before_data(qt_app: QApplication) -> None:
    view = IntelView()

    assert view._stack.currentIndex() == 0
    assert view.model.total_rows == 0

    view.set_indicators([])
    assert view._stack.currentIndex() == 0


def test_set_indicators_populates_virtualized_table(qt_app: QApplication) -> None:
    view = IntelView()
    view.set_indicators([_record(), _record("evil.example.com", ioc_type="domain")])

    assert view._stack.currentIndex() == 1
    assert view.model.total_rows == 2
    assert view.model.rowCount() == 2
    assert "2 INDICADORES" in view._count.text()
    assert view._model.data(view.model.index(0, 2), Qt.ItemDataRole.DisplayRole) == "87 / 100"


def test_type_and_risk_filters(qt_app: QApplication) -> None:
    view = IntelView()
    view.set_indicators(
        [
            _record("http://a.example.com", ioc_type="url", risk=90),
            _record("b.example.com", ioc_type="domain", risk=20),
            _record("c.example.com", ioc_type="domain", risk=70),
        ]
    )

    view.set_type_filter("domain")
    assert view.model.total_rows == 2

    view.set_min_risk(50)
    assert view.model.total_rows == 1
    assert view.model.rows[0]["value"] == "c.example.com"

    view.set_type_filter(None)
    view.set_min_risk(0)
    assert view.model.total_rows == 3


def test_defang_toggle_updates_rows_and_detail(qt_app: QApplication) -> None:
    view = IntelView()
    view.set_indicators([_record()])

    assert view.masked is True
    display = view.model.data(view.model.index(0, 0), Qt.ItemDataRole.DisplayRole)
    assert "[.]" in str(display)

    view.set_masked(False)
    display = view.model.data(view.model.index(0, 0), Qt.ItemDataRole.DisplayRole)
    assert display == "http://evil.example.com/a"

    view.set_masked(True)
    assert view.defang_button.isChecked() is True


def test_search_filters_by_raw_and_masked_values(qt_app: QApplication) -> None:
    view = IntelView()
    view.set_indicators([_record("http://evil.example.com"), _record("8.8.8.8", ioc_type="ipv4")])

    view._on_search("evil")
    assert view.model.total_rows == 1
    view._on_search("8[.]8[.]8[.]8")
    assert view.model.total_rows == 1
    view._on_search("")
    assert view.model.total_rows == 2


def test_selection_shows_explainable_breakdown(qt_app: QApplication) -> None:
    view = IntelView()
    view.set_indicators([_record(breakdown=_breakdown())])
    selected: list[IntelRecord] = []
    view.selection_changed.connect(selected.append)

    assert view.select_key("url:http://evil.example.com/a") is True

    assert selected and selected[0].risk_score == 87
    assert "Score 71/100" in view._detail_body.text()
    assert "REPUTATION" in view._detail_body.text()
    assert "vt_positives" in view._detail_body.text()
    assert "hxxp://" in view._detail_title.text()
    assert "Valor original: http://evil.example.com/a" in view._detail_raw.text()


def test_pagination_materializes_one_page(qt_app: QApplication) -> None:
    view = IntelView()
    view.set_indicators([_record(f"http://host-{index}.example.com") for index in range(250)])

    assert view.model.rowCount() == 100
    assert view._page_label.text() == "1-100 de 250"

    view._next_page()
    assert view.model.rowCount() == 100
    assert view._page_label.text() == "101-200 de 250"

    view._next_page()
    assert view.model.rowCount() == 50
    assert view._page_label.text() == "201-250 de 250"
    assert view.next_button.isEnabled() is False

    view._previous_page()
    assert view._page_label.text() == "101-200 de 250"


def test_load_batch_aggregates_legacy_rows(
    qt_app: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.repositories.analysis_repositories import IoCRepository

    rows = [
        SimpleNamespace(ioc_type=SimpleNamespace(name="IP"), value="8.8.8.8", frequency=2),
        SimpleNamespace(ioc_type=SimpleNamespace(name="IP"), value="8.8.8.8", frequency=3),
        SimpleNamespace(
            ioc_type=SimpleNamespace(name="EMAIL"), value="a@evil.example.com", frequency=1
        ),
    ]
    monkeypatch.setattr(IoCRepository, "get_by_batch", lambda self, batch_id: rows)

    view = IntelView()
    view.load_batch(7)

    assert view.model.total_rows == 2
    records = {record.key: record for record in view.records}
    assert records["ipv4:8.8.8.8"].occurrences == 5
    assert records["email:a@evil.example.com"].sources == ("ingesta",)


def test_render_breakdown_without_data() -> None:
    assert "Sin desglose" in render_breakdown({})
    assert "Sin desglose" in render_breakdown({"score": 0})
