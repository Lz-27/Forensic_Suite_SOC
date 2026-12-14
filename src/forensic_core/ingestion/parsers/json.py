"""Parser JSON, NDJSON y JSON-Lines (F3-03).

El caso común (NDJSON/JSON-Lines) se procesa línea a línea. Un documento JSON
completo se acepta con un límite de tamaño configurable para no romper la regla
de streaming: si supera el límite se rechaza con un error controlado.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, BinaryIO, Final

from forensic_core.ingestion.parsers._fields import event_from_mapping
from forensic_core.ingestion.parsers._textio import DEFAULT_MAX_LINES, open_text_stream
from forensic_core.ports.parsing import ParseContext, RawEvent

_ORJSON: Any = None
try:  # pragma: no cover - dependencia opcional
    import orjson as _orjson_module
except ImportError:  # pragma: no cover
    pass
else:  # pragma: no cover
    _ORJSON = _orjson_module

__all__ = ["JsonParser"]

_CONTAINER_KEYS: Final[tuple[str, ...]] = ("events", "records", "logs", "entries", "data")
_DEFAULT_MAX_DOCUMENT_BYTES = 64 * 1024 * 1024


def _loads(text: str) -> Any:
    if _ORJSON is not None:  # pragma: no cover - solo si está instalado
        return _ORJSON.loads(text)
    return json.loads(text)


class JsonParser:
    """Parser de NDJSON con *fallback* acotado para documentos completos."""

    name = "json"

    def __init__(
        self,
        *,
        source_type: str = "json",
        max_document_bytes: int = _DEFAULT_MAX_DOCUMENT_BYTES,
        max_records: int = DEFAULT_MAX_LINES,
    ) -> None:
        if max_document_bytes < 1:
            raise ValueError("max_document_bytes debe ser >= 1.")
        if max_records < 1:
            raise ValueError("max_records debe ser >= 1.")
        self.source_type = source_type
        self.max_document_bytes = max_document_bytes
        self.max_records = max_records
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        suffix = path.suffix.lower()
        if suffix in {".ndjson", ".jsonl"}:
            self.last_sniff_reason = f"extensión {suffix}"
            return 0.95
        if suffix == ".json":
            self.last_sniff_reason = "extensión .json"
            return 0.9
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
        if not text:
            return 0.0
        if text.startswith(("{", "[")):
            self.last_sniff_reason = "contenido JSON"
            return 0.8
        first = text.splitlines()[0]
        if first.startswith(("{", "[")):
            self.last_sniff_reason = "JSON Lines"
            return 0.75
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        with open_text_stream(stream) as handle:
            first_line = ""
            for line in handle:
                if line.strip():
                    first_line = line
                    break
            if not first_line:
                return

            yield from self._parse_first(first_line, handle)

    def _parse_first(self, first_line: str, handle: Iterable[str]) -> Iterator[RawEvent]:
        try:
            parsed = _loads(first_line)
        except (ValueError, json.JSONDecodeError):
            yield from self._parse_document(first_line, handle)
            return

        emitted = 0
        for record in _iter_records(parsed):
            if emitted >= self.max_records:
                return
            emitted += 1
            yield self._record(record)

        for line in handle:
            if emitted >= self.max_records:
                return
            if not line.strip():
                continue
            try:
                parsed = _loads(line)
            except (ValueError, json.JSONDecodeError):
                # Una línea corrupta no invalida el resto del NDJSON.
                yield RawEvent(
                    parser=f"{self.name}.invalid",
                    message=line.strip()[:512],
                    raw=line.rstrip("\r\n"),
                    source_type=self.source_type,
                    fields={"invalid_json": True},
                )
                continue
            for record in _iter_records(parsed):
                if emitted >= self.max_records:
                    return
                emitted += 1
                yield self._record(record)

    def _parse_document(self, first_line: str, handle: Iterable[str]) -> Iterator[RawEvent]:
        remainder = first_line + "".join(handle)
        if len(remainder) > self.max_document_bytes:
            raise ValueError(
                f"Documento JSON mayor de {self.max_document_bytes} bytes; "
                "use NDJSON/JSON-Lines para streaming."
            )
        parsed = _loads(remainder)
        for index, record in enumerate(_iter_records(parsed)):
            if index >= self.max_records:
                return
            yield self._record(record)

    def _record(self, record: dict[str, Any]) -> RawEvent:
        return event_from_mapping(
            record,
            parser=self.name,
            source_type=self.source_type,
            raw=json.dumps(record, ensure_ascii=False, default=str),
        )


def _iter_records(parsed: Any) -> Iterator[dict[str, Any]]:
    """Normaliza listas, objetos sueltos y contenedores ``{"events": [...]}``."""

    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                yield item
        return
    if not isinstance(parsed, dict):
        return
    if len(parsed) == 1:
        key, value = next(iter(parsed.items()))
        if key in _CONTAINER_KEYS and isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    yield item
            return
    yield parsed
