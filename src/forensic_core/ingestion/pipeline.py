"""Pipeline de ingesta universal y cuarentena (F3-10).

Orquesta la selección de parser, la expansión recursiva de archivos comprimidos y
el aislamiento de errores por archivo. Un fallo de un parser nunca detiene el
lote: el archivo se registra en cuarentena con el motivo y el pipeline continúa.

El progreso es opcional y se publica mediante ``ProgressReporter`` del núcleo
headless, de modo que CLI, API y Qt comparten el mismo contrato.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from forensic_core.ingestion.archives import (
    ArchiveLimits,
    detect_archive_format,
    iter_archive_members,
)
from forensic_core.ingestion.parsers.artifacts import (
    BashHistoryParser,
    PowerShellHistoryParser,
)
from forensic_core.ingestion.parsers.cef import CefParser, LeefParser
from forensic_core.ingestion.parsers.csv import CsvParser
from forensic_core.ingestion.parsers.evtx import EvtxParser
from forensic_core.ingestion.parsers.firewall import (
    NetfilterParser,
    PfSenseFilterlogParser,
)
from forensic_core.ingestion.parsers.json import JsonParser
from forensic_core.ingestion.parsers.pcap import PcapParser
from forensic_core.ingestion.parsers.plaintext import PlaintextParser
from forensic_core.ingestion.parsers.syslog import SyslogParser
from forensic_core.ingestion.parsers.web import ApacheAccessParser, IisW3cParser
from forensic_core.ingestion.parsers.xml import XmlParser
from forensic_core.ingestion.registry import ParserRegistry, read_head
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = [
    "DEFAULT_MAX_DEPTH",
    "IngestionPipeline",
    "PipelineReport",
    "ProgressSink",
    "QuarantineEntry",
    "QuarantineStore",
    "default_registry",
]

_LOGGER = logging.getLogger(__name__)
_HEAD_BYTES = 512
_HASH_LIMIT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_DEPTH = 2

QuarantineCallback = Callable[[Path, str, int | None], None]


class ProgressSink(Protocol):
    """Subconjunto estructural de ``ProgressReporter`` que usa el pipeline."""

    total: int

    def start(self, message: str = "") -> int: ...

    def update(
        self,
        current: int | None = None,
        *,
        message: str = "",
        force: bool = False,
    ) -> bool: ...

    def completed(self, result: object | None = None, message: str = "") -> int: ...


@dataclass(slots=True)
class PipelineReport:
    """Resumen agregado de una ejecución del pipeline."""

    files_seen: int = 0
    files_parsed: int = 0
    files_quarantined: int = 0
    events: int = 0
    by_parser: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class QuarantineEntry:
    """Archivo aislado por el pipeline."""

    path: str
    reason: str
    occurred_at: str
    size: int | None = None
    sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "path": self.path,
            "reason": self.reason,
            "occurred_at": self.occurred_at,
        }
        if self.size is not None:
            data["size"] = self.size
        if self.sha256 is not None:
            data["sha256"] = self.sha256
        return data


class QuarantineStore:
    """Registro JSON Lines de archivos que no se pudieron procesar."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def record(
        self,
        *,
        path: str | Path,
        reason: str,
        size: int | None = None,
        sha256: str | None = None,
    ) -> QuarantineEntry:
        entry = QuarantineEntry(
            path=str(path),
            reason=reason,
            occurred_at=datetime.now(tz=UTC).isoformat(),
            size=size,
            sha256=sha256,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        return entry

    def entries(self) -> list[QuarantineEntry]:
        if not self.path.exists():
            return []
        result: list[QuarantineEntry] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                text = line.strip()
                if not text:
                    continue
                payload = json.loads(text)
                result.append(
                    QuarantineEntry(
                        path=str(payload.get("path", "")),
                        reason=str(payload.get("reason", "")),
                        occurred_at=str(payload.get("occurred_at", "")),
                        size=payload.get("size"),
                        sha256=payload.get("sha256"),
                    )
                )
        return result

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)


def default_registry() -> ParserRegistry:
    """Registry con todos los parsers F3 en orden de especialización."""

    return ParserRegistry(
        [
            EvtxParser(),
            PcapParser(),
            CefParser(),
            LeefParser(),
            SyslogParser(),
            ApacheAccessParser(),
            IisW3cParser(),
            NetfilterParser(),
            PfSenseFilterlogParser(),
            PowerShellHistoryParser(),
            BashHistoryParser(),
            JsonParser(),
            CsvParser(),
            XmlParser(),
            PlaintextParser(),
        ]
    )


class IngestionPipeline:
    """Selecciona parsers, expande comprimidos y aísla errores por archivo."""

    def __init__(
        self,
        registry: ParserRegistry | None = None,
        *,
        limits: ArchiveLimits | None = None,
        quarantine: QuarantineStore | None = None,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> None:
        if max_depth < 0:
            raise ValueError("max_depth debe ser >= 0.")
        self.registry = registry or default_registry()
        self.limits = limits or ArchiveLimits()
        self.quarantine = quarantine
        self.max_depth = max_depth

    # -- recorrido de entradas -----------------------------------------
    def iter_files(self, sources: Iterable[str | Path]) -> Iterator[Path]:
        """Expande directorios de forma recursiva y ordenada."""

        for source in sources:
            path = Path(source)
            if path.is_dir():
                for child in sorted(path.rglob("*")):
                    if child.is_file():
                        yield child
            else:
                yield path

    def iter_events(
        self,
        sources: Iterable[str | Path],
        ctx: ParseContext,
    ) -> Iterator[tuple[Path, RawEvent]]:
        """Emite ``(archivo, evento)`` aislando cualquier error en cuarentena."""

        for path in self.iter_files(sources):
            on_error = self._error_handler()
            for raw in self._stream_file(path, ctx, on_error):
                yield path, raw

    # -- ejecución con informe y progreso ------------------------------
    def run(
        self,
        sources: Iterable[str | Path],
        ctx: ParseContext,
        *,
        consumer: Callable[[Path, RawEvent], None] | None = None,
        progress: ProgressSink | None = None,
        operation: str = "ingest",
    ) -> PipelineReport:
        files = list(self.iter_files(sources))
        report = PipelineReport(files_seen=len(files))
        if progress is not None:
            progress.total = len(files)
            progress.start(f"{len(files)} archivos")

        for index, path in enumerate(files, start=1):
            errors_before = len(report.errors)
            emitted = 0
            on_error = self._collecting_handler(report)
            for raw in self._stream_file(path, ctx, on_error):
                emitted += 1
                report.events += 1
                report.by_parser[raw.parser] = report.by_parser.get(raw.parser, 0) + 1
                if consumer is not None:
                    consumer(path, raw)
            if emitted or len(report.errors) == errors_before:
                report.files_parsed += 1
            if progress is not None:
                progress.update(index, message=str(path), force=index == len(files))

        if progress is not None:
            progress.completed(report)
        return report

    # -- internos -------------------------------------------------------
    def _stream_file(
        self,
        path: Path,
        ctx: ParseContext,
        on_error: QuarantineCallback,
    ) -> Iterator[RawEvent]:
        try:
            head = read_head(path, _HEAD_BYTES)
        except OSError as exc:
            on_error(path, f"lectura: {exc}", None)
            return

        try:
            archive_format = detect_archive_format(head, path.name)
            if archive_format is not None:
                with path.open("rb") as stream:
                    yield from self._stream_archive(stream, path, ctx, on_error, depth=0)
                return

            choice = self.registry.choose(head, path)
            if choice is None:
                on_error(path, "sin parser aplicable", _size(path))
                return
            with path.open("rb") as stream:
                yield from choice.parser.parse(stream, ctx)
        except Exception as exc:
            on_error(path, f"{type(exc).__name__}: {exc}", _size(path))

    def _stream_archive(
        self,
        stream: BinaryIO,
        path: Path,
        ctx: ParseContext,
        on_error: QuarantineCallback,
        *,
        depth: int,
    ) -> Iterator[RawEvent]:
        for member in iter_archive_members(stream, name=path.name, limits=self.limits):
            member_path = path.parent / member.name
            member_ctx = replace(ctx, path=member_path)
            try:
                for raw in self._stream_member(
                    member.stream, member_path, member.size, member_ctx, on_error, depth=depth
                ):
                    fields = dict(raw.fields)
                    fields.setdefault("archive_member", member.name)
                    fields.setdefault("archive_path", str(path))
                    yield replace(raw, fields=fields)
            finally:
                member.stream.close()

    def _stream_member(
        self,
        stream: BinaryIO,
        path: Path,
        size: int,
        ctx: ParseContext,
        on_error: QuarantineCallback,
        *,
        depth: int,
    ) -> Iterator[RawEvent]:
        try:
            head = stream.read(_HEAD_BYTES)
            stream.seek(0)
        except OSError as exc:
            on_error(path, f"lectura: {exc}", size)
            return

        archive_format = detect_archive_format(head, path.name)
        if archive_format is not None:
            if depth >= self.max_depth:
                on_error(path, "profundidad de archivos comprimidos excedida", size)
                return
            yield from self._stream_archive(stream, path, ctx, on_error, depth=depth + 1)
            return

        choice = self.registry.choose(head, path)
        if choice is None:
            on_error(path, "sin parser aplicable", size)
            return
        try:
            yield from choice.parser.parse(stream, ctx)
        except Exception as exc:
            on_error(path, f"{type(exc).__name__}: {exc}", size)

    def _error_handler(self) -> QuarantineCallback:
        def on_error(path: Path, reason: str, size: int | None) -> None:
            self._quarantine(path, reason, size)

        return on_error

    def _collecting_handler(self, report: PipelineReport) -> QuarantineCallback:
        def on_error(path: Path, reason: str, size: int | None) -> None:
            report.files_quarantined += 1
            report.errors.append(f"{path}: {reason}")
            self._quarantine(path, reason, size)

        return on_error

    def _quarantine(self, path: Path, reason: str, size: int | None) -> None:
        _LOGGER.warning("Archivo en cuarentena %s: %s", path, reason)
        if self.quarantine is None:
            return
        if size is None and path.exists():
            size = _size(path)
        digest = _sha256(path) if path.is_file() else None
        try:
            self.quarantine.record(path=path, reason=reason, size=size, sha256=digest)
        except OSError:
            _LOGGER.exception("No se pudo escribir la cuarentena para %s", path)


def _size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _sha256(path: Path) -> str | None:
    size = _size(path)
    if size is None or size > _HASH_LIMIT_BYTES:
        return None
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()
