"""F3-10: pipeline de ingesta universal y cuarentena."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from forensic_core.ingestion.pipeline import (
    IngestionPipeline,
    PipelineReport,
    QuarantineStore,
    default_registry,
)
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.unit


def _ctx(**overrides: object) -> ParseContext:
    data: dict[str, object] = {"case_id": 1, "batch_id": 1}
    data.update(overrides)
    return ParseContext(**data)  # type: ignore[arg-type]


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_default_registry_includes_parsers() -> None:
    names = {parser.name for parser in default_registry().parsers}

    assert {
        "evtx",
        "pcap",
        "cef",
        "leef",
        "syslog",
        "apache",
        "iis",
        "firewall.netfilter",
        "firewall.pfsense",
        "powershell_history",
        "bash_history",
        "json",
        "csv",
        "xml",
        "plaintext",
    } <= names


def test_plaintext_file_is_ingested(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_text("2026-01-01T10:00:00Z Failed password for root\n", encoding="utf-8")

    events = list(IngestionPipeline().iter_events([log], _ctx()))

    assert len(events) == 1
    path, event = events[0]
    assert path == log
    assert isinstance(event, RawEvent)
    assert event.parser == "plaintext"


def test_directory_is_expanded_recursively(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.log").write_text("hola\n", encoding="utf-8")
    (tmp_path / "sub" / "b.log").write_text("mundo\n", encoding="utf-8")

    events = list(IngestionPipeline().iter_events([tmp_path], _ctx()))

    assert sorted(path.name for path, _ in events) == ["a.log", "b.log"]


def test_json_is_selected_over_plaintext(tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    path.write_text('{"message":"uno"}\n{"message":"dos"}\n', encoding="utf-8")

    events = list(IngestionPipeline().iter_events([path], _ctx()))

    assert [event.parser for _, event in events] == ["json", "json"]


def test_zip_members_are_ingested(tmp_path: Path) -> None:
    path = tmp_path / "evidencia.zip"
    path.write_bytes(_zip({"a.log": b"uno\n", "sub/b.log": b"dos\n"}))

    events = list(IngestionPipeline().iter_events([path], _ctx()))

    assert sorted(raw.message for _, raw in events) == ["dos", "uno"]
    assert all(event_path == path for event_path, _ in events)
    assert sorted(raw.fields["archive_member"] for _, raw in events) == ["a.log", "sub/b.log"]
    assert all(raw.fields["archive_path"] == str(path) for _, raw in events)


def test_nested_archive_is_expanded(tmp_path: Path) -> None:
    inner = _zip({"deep.log": b"profundo\n"})
    path = tmp_path / "outer.zip"
    path.write_bytes(_zip({"inner.zip": inner}))

    events = list(IngestionPipeline().iter_events([path], _ctx()))

    assert len(events) == 1
    assert events[0][1].message == "profundo"


def test_nested_archive_depth_limit(tmp_path: Path) -> None:
    inner = _zip({"deep.log": b"profundo\n"})
    path = tmp_path / "outer.zip"
    path.write_bytes(_zip({"inner.zip": inner}))
    quarantine = QuarantineStore(tmp_path / "quarantine.jsonl")

    events = list(IngestionPipeline(max_depth=0, quarantine=quarantine).iter_events([path], _ctx()))

    assert events == []
    assert "profundidad" in quarantine.entries()[0].reason


def test_unparseable_file_is_quarantined(tmp_path: Path) -> None:
    path = tmp_path / "binario.dat"
    path.write_bytes(bytes(range(256)))
    quarantine = QuarantineStore(tmp_path / "q.jsonl")

    events = list(IngestionPipeline(quarantine=quarantine).iter_events([path], _ctx()))

    assert events == []
    entries = quarantine.entries()
    assert len(entries) == 1
    assert entries[0].path == str(path)
    assert entries[0].size == 256
    assert entries[0].sha256 is not None


def test_corrupt_archive_is_quarantined(tmp_path: Path) -> None:
    path = tmp_path / "roto.zip"
    path.write_bytes(b"PK\x03\x04 datos corruptos")
    quarantine = QuarantineStore(tmp_path / "q.jsonl")

    list(IngestionPipeline(quarantine=quarantine).iter_events([path], _ctx()))

    entries = quarantine.entries()
    assert len(entries) == 1
    assert "ArchiveError" in entries[0].reason


def test_missing_file_is_quarantined(tmp_path: Path) -> None:
    quarantine = QuarantineStore(tmp_path / "q.jsonl")

    list(IngestionPipeline(quarantine=quarantine).iter_events([tmp_path / "nope"], _ctx()))

    entries = quarantine.entries()
    assert len(entries) == 1
    assert "lectura" in entries[0].reason


def test_run_report_and_consumer(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("hola\n", encoding="utf-8")
    (tmp_path / "b.log").write_text("mundo\n", encoding="utf-8")
    consumed: list[tuple[Path, RawEvent]] = []

    report = IngestionPipeline().run(
        [tmp_path], _ctx(), consumer=lambda path, raw: consumed.append((path, raw))
    )

    assert isinstance(report, PipelineReport)
    assert report.files_seen == 2
    assert report.files_parsed == 2
    assert report.events == 2
    assert report.by_parser == {"plaintext": 2}
    assert len(consumed) == 2


def test_run_counts_quarantine(tmp_path: Path) -> None:
    (tmp_path / "bin.dat").write_bytes(bytes(range(256)))
    quarantine = QuarantineStore(tmp_path / "q.jsonl")

    report = IngestionPipeline(quarantine=quarantine).run([tmp_path], _ctx())

    assert report.files_quarantined == 1
    assert report.files_parsed == 0
    assert report.errors


class _FakeProgress:
    def __init__(self) -> None:
        self.total = 0
        self.started = False
        self.updates: list[tuple[int, str, bool]] = []
        self.completed_with: object | None = None

    def start(self, message: str = "") -> int:
        self.started = True
        return 1

    def update(
        self,
        current: int | None = None,
        *,
        message: str = "",
        force: bool = False,
    ) -> bool:
        self.updates.append((current or 0, message, force))
        return True

    def completed(self, result: object | None = None, message: str = "") -> int:
        self.completed_with = result
        return 1


def test_run_publishes_progress(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("hola\n", encoding="utf-8")
    progress = _FakeProgress()

    report = IngestionPipeline().run([tmp_path], _ctx(), progress=progress)

    assert progress.started
    assert progress.total == 1
    assert progress.updates[0][0] == 1
    assert progress.completed_with is report


def test_quarantine_store_roundtrip(tmp_path: Path) -> None:
    store = QuarantineStore(tmp_path / "q.jsonl")

    store.record(path="a.log", reason="sin parser", size=10, sha256="abc")
    store.record(path="b.log", reason="corrupto")

    entries = store.entries()
    assert [entry.path for entry in entries] == ["a.log", "b.log"]
    assert entries[0].sha256 == "abc"
    assert entries[1].size is None

    store.clear()
    assert store.entries() == []


def test_max_depth_validation() -> None:
    with pytest.raises(ValueError):
        IngestionPipeline(max_depth=-1)


class _FakeRepository:
    def __init__(self) -> None:
        self.events: list[object] = []

    def count(self, *, case_id: int, batch_id: int) -> int:
        return 0

    def add_many(self, events: list[object]) -> int:
        self.events.extend(events)
        return len(events)


def test_use_case_execute_paths(tmp_path: Path) -> None:
    from typing import cast

    from forensic_core.application.use_cases.ingest import IngestEventsUseCase
    from forensic_core.ingestion.normalizer import EventNormalizer
    from forensic_core.storage.repositories.event_repository import EventRepository

    log = tmp_path / "auth.log"
    log.write_text("2026-01-01T10:00:00Z Failed password for root\n", encoding="utf-8")
    repository = _FakeRepository()
    use_case = IngestEventsUseCase(EventNormalizer(), cast(EventRepository, repository))

    stats = use_case.execute_paths([log], _ctx())

    assert stats.received == 1
    assert stats.stored == 1
    assert len(repository.events) == 1
