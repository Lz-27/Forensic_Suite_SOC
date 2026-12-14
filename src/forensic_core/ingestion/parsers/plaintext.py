"""Parser de texto plano y logs de línea (F3-02).

Reconoce marcas de tiempo al inicio de línea (ISO-8601, syslog, Apache, fecha
local), agrupa líneas de continuación y emite un ``RawEvent`` por registro.
El texto original se conserva íntegro en ``raw``; el mensaje es la línea sin la
marca temporal para que la detección no se contamine con prefijos.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, Final

from forensic_core.ingestion.parsers._textio import (
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_LINES,
    iter_text_lines,
)
from forensic_core.ingestion.sniffer import looks_binary
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["PlaintextParser", "extract_timestamp_prefix"]

# Formatos ordenados del más específico al más laxo.
_TIMESTAMP_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(
        r"^\s*(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s*"
    ),
    re.compile(r"^\s*\[(?P<ts>\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]\s*"),
    re.compile(r"^\s*(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"),
    re.compile(r"^\s*(?P<ts>\d{2}[/-]\d{2}[/-]\d{4}[ T]\d{2}:\d{2}:\d{2})\s*"),
    re.compile(r"^\s*(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s*"),
)

_FAILURE_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(failed|failure|denied|invalid|error|refused|rejected)\b"
)
_SUCCESS_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(accepted|success|succeeded|allowed|granted|ok)\b"
)
_SEVERITY_HINTS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"\b(emerg|panic|critical|alert)\b"), "critical"),
    (re.compile(r"\b(error|failed|denied|refused)\b"), "high"),
    (re.compile(r"\bwarn(?:ing)?\b"), "medium"),
    (re.compile(r"\bnotice\b"), "low"),
    (re.compile(r"\b(info|debug|trace)\b"), "info"),
)


def extract_timestamp_prefix(line: str) -> tuple[str | None, str]:
    """Separa la marca temporal del mensaje; devuelve ``(ts_raw, resto)``."""

    for pattern in _TIMESTAMP_PATTERNS:
        match = pattern.match(line)
        if match is not None:
            return match.group("ts"), line[match.end() :]
    return None, line.lstrip()


class PlaintextParser:
    """Parser genérico de logs de una línea con continuación multilínea."""

    name = "plaintext"

    def __init__(
        self,
        *,
        source_type: str = "plaintext",
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_lines: int = DEFAULT_MAX_LINES,
        multiline: bool = True,
    ) -> None:
        if max_line_bytes < 1:
            raise ValueError("max_line_bytes debe ser >= 1.")
        if max_lines < 1:
            raise ValueError("max_lines debe ser >= 1.")
        self.source_type = source_type
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines
        self.multiline = multiline
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if not head or looks_binary(head):
            self.last_sniff_reason = "binario"
            return 0.0
        text = head.decode("utf-8", errors="replace")
        first = next((line for line in text.splitlines() if line.strip()), "")
        ts_raw, _ = extract_timestamp_prefix(first)
        if ts_raw is not None:
            self.last_sniff_reason = "línea con timestamp"
            return 0.6
        self.last_sniff_reason = "texto plano decodificable"
        return 0.3

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        pending_ts: str | None = None
        pending_lines: list[str] = []
        pending_number = 0
        pending_truncated = False

        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            ts_raw, _ = extract_timestamp_prefix(line.text)
            is_continuation = (
                self.multiline
                and bool(pending_lines)
                and ts_raw is None
                and line.text[:1].isspace()
            )
            if is_continuation:
                pending_lines.append(line.text)
                pending_truncated = pending_truncated or line.truncated
                continue

            if pending_lines:
                yield self._build(pending_ts, pending_lines, pending_number, pending_truncated, ctx)

            if not line.text.strip():
                pending_ts = None
                pending_lines = []
                pending_truncated = False
                continue

            pending_ts = ts_raw
            pending_lines = [line.text]
            pending_number = line.number
            pending_truncated = line.truncated

        if pending_lines:
            yield self._build(pending_ts, pending_lines, pending_number, pending_truncated, ctx)

    def _build(
        self,
        ts_raw: str | None,
        lines: list[str],
        line_number: int,
        truncated: bool,
        ctx: ParseContext,
    ) -> RawEvent:
        raw = "\n".join(lines)
        _, first_message = extract_timestamp_prefix(lines[0])
        message = "\n".join([first_message, *lines[1:]]) if len(lines) > 1 else first_message
        fields: dict[str, object] = {
            "line_no": line_number,
            "line_count": len(lines),
        }
        if truncated:
            fields["truncated"] = True
        if ts_raw is None:
            fields["no_timestamp"] = True
        folded = raw.casefold()
        return RawEvent(
            parser=self.name,
            message=message.strip() or raw.strip(),
            raw=raw,
            source_type=self.source_type,
            ts_raw=ts_raw,
            outcome=_infer_outcome(folded),
            severity=_infer_severity(folded),
            fields=fields,
        )


def _infer_outcome(text: str) -> str | None:
    if _FAILURE_RE.search(text):
        return "failure"
    if _SUCCESS_RE.search(text):
        return "success"
    return None


def _infer_severity(text: str) -> str | None:
    for pattern, severity in _SEVERITY_HINTS:
        if pattern.search(text):
            return severity
    return None
