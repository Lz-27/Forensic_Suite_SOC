"""Parser CSV/TSV con cabecera (F3-03).

Usa ``csv.DictReader`` sobre el stream de texto, detecta el separador por la
cabecera y conserva cada fila completa en ``fields``. No carga el archivo en
memoria y respeta el límite de filas configurado.
"""

from __future__ import annotations

import csv
from collections.abc import Iterator
from itertools import chain
from pathlib import Path
from typing import BinaryIO, Final

from forensic_core.ingestion.parsers._fields import event_from_mapping
from forensic_core.ingestion.parsers._textio import DEFAULT_MAX_LINES, open_text_stream
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["CsvParser"]

_DELIMITERS: Final[tuple[str, ...]] = (",", ";", "\t", "|")
_MESSAGE_COLUMNS: Final[tuple[str, ...]] = ("message", "msg", "event", "description", "details")


class CsvParser:
    """Parser de archivos separados por delimitador con fila de cabecera."""

    name = "csv"

    def __init__(
        self,
        *,
        source_type: str = "csv",
        max_rows: int = DEFAULT_MAX_LINES,
        delimiter: str | None = None,
    ) -> None:
        if max_rows < 1:
            raise ValueError("max_rows debe ser >= 1.")
        if delimiter is not None and len(delimiter) != 1:
            raise ValueError("delimiter debe ser un único carácter.")
        self.source_type = source_type
        self.max_rows = max_rows
        self.delimiter = delimiter
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        suffix = path.suffix.lower()
        if suffix in {".csv", ".tsv"}:
            self.last_sniff_reason = f"extensión {suffix}"
            return 0.9
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
        lines = [line for line in text.splitlines()[:5] if line.strip()]
        if len(lines) < 2:
            return 0.0
        detected = _detect_delimiter(lines)
        if detected is None:
            return 0.0
        self.last_sniff_reason = f"delimitador {detected!r}"
        return 0.7

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        with open_text_stream(stream) as handle:
            header = handle.readline()
            if not header.strip():
                return
            delimiter = self.delimiter or _detect_delimiter([header]) or ","
            reader = csv.DictReader(
                chain([header], handle),
                delimiter=delimiter,
                restkey="_extra",
                restval="",
            )
            fieldnames = [name.strip() for name in (reader.fieldnames or [])]
            reader.fieldnames = fieldnames
            for index, row in enumerate(reader):
                if index >= self.max_rows:
                    return
                data = {str(key): value for key, value in row.items() if key is not None}
                raw = delimiter.join("" if value is None else str(value) for value in row.values())
                yield event_from_mapping(
                    data,
                    parser=self.name,
                    source_type=self.source_type,
                    raw=raw,
                    fallback_message=_row_message(data),
                )


def _detect_delimiter(sample_lines: list[str]) -> str | None:
    for delimiter in _DELIMITERS:
        counts = {line.count(delimiter) for line in sample_lines if line.strip()}
        if len(counts) == 1 and counts.pop() >= 1:
            return delimiter
    return None


def _row_message(data: dict[str, object]) -> str:
    for column in _MESSAGE_COLUMNS:
        for key, value in data.items():
            if key.casefold() == column and value not in (None, ""):
                return str(value)
    return " | ".join(str(value) for value in data.values() if value not in (None, ""))
