"""Utilidades de streaming de texto compartidas por los parsers (F3-02).

Los parsers reciben un ``BinaryIO`` y nunca cargan el archivo completo. Esta
capa detecta la codificación con una muestra, respeta BOM y acota la longitud
de cada línea sin cerrar el stream del llamador.
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import BinaryIO

from forensic_core.ingestion.readers import detect_encoding

__all__ = [
    "DEFAULT_MAX_LINES",
    "DEFAULT_MAX_LINE_BYTES",
    "TextLine",
    "iter_text_lines",
    "open_text_stream",
]

DEFAULT_MAX_LINE_BYTES = 64 * 1024
DEFAULT_MAX_LINES = 5_000_000
_SAMPLE_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class TextLine:
    """Línea decodificada con metadatos de truncado."""

    number: int
    text: str
    truncated: bool = False


class _PrefixedRaw(io.RawIOBase):
    """Expone una cabecera ya leída antes del resto del stream."""

    def __init__(self, prefix: bytes, stream: BinaryIO) -> None:
        self._prefix = memoryview(prefix)
        self._stream = stream
        self._offset = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        view = memoryview(buffer).cast("B")
        written = 0
        if self._offset < len(self._prefix):
            chunk = self._prefix[self._offset : self._offset + len(view)]
            view[: len(chunk)] = chunk
            self._offset += len(chunk)
            written = len(chunk)
            if written == len(view):
                return written
        data = self._stream.read(len(view) - written)
        if not data:
            return written
        payload = bytes(data)
        view[written : written + len(payload)] = payload
        return written + len(payload)


@contextmanager
def open_text_stream(
    stream: BinaryIO,
    *,
    encoding: str | None = None,
    sample_bytes: int = _SAMPLE_BYTES,
) -> Iterator[io.TextIOWrapper]:
    """Envuelve el stream en texto sin cerrar el descriptor original."""

    prefix = b""
    if encoding is None:
        try:
            prefix = stream.read(sample_bytes)
            encoding = detect_encoding(prefix)
        except Exception:
            prefix = b""
            encoding = "utf-8"
    raw = _PrefixedRaw(prefix, stream)
    buffered = io.BufferedReader(raw, buffer_size=64 * 1024)
    wrapper = io.TextIOWrapper(
        buffered,
        encoding=encoding,
        errors="replace",
        newline="",
        write_through=False,
    )
    try:
        yield wrapper
    finally:
        with suppress(ValueError, OSError):  # pragma: no cover - cierre defensivo
            wrapper.detach()


def iter_text_lines(
    stream: BinaryIO,
    *,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_lines: int = DEFAULT_MAX_LINES,
    encoding: str | None = None,
) -> Iterator[TextLine]:
    """Genera líneas acotadas y truncadas de forma explícita."""

    if max_line_bytes < 1:
        raise ValueError("max_line_bytes debe ser >= 1.")
    if max_lines < 1:
        raise ValueError("max_lines debe ser >= 1.")

    with open_text_stream(stream, encoding=encoding) as handle:
        number = 0
        while number < max_lines:
            chunk = handle.readline(max_line_bytes + 1)
            if not chunk:
                return
            truncated = False
            if len(chunk) > max_line_bytes and not chunk.endswith(("\n", "\r")):
                truncated = True
                chunk = chunk[:max_line_bytes]
                while True:
                    remainder = handle.readline(64 * 1024)
                    if not remainder or remainder.endswith(("\n", "\r")):
                        break
            number += 1
            yield TextLine(number=number, text=chunk.rstrip("\r\n"), truncated=truncated)
