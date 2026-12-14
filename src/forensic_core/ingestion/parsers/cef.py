"""Parser ArcSight CEF y IBM QRadar LEEF (F3-05).

CEF usa cabecera delimitada por ``|`` y extensión ``clave=valor`` con escapes
``\\=``, ``\\\\`` y ``\\n``. LEEF comparte la cabecera pero la extensión usa un
delimitador configurable (tab por defecto). Los valores originales se conservan
en ``fields`` y se mapean alias habituales (``src``, ``dst``, ``spt``…).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO, Final

from forensic_core.ingestion.parsers._fields import event_from_mapping
from forensic_core.ingestion.parsers._textio import (
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_LINES,
    iter_text_lines,
)
from forensic_core.ingestion.sniffer import looks_binary
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["CefParser", "LeefParser", "parse_cef_extensions", "parse_leef_extensions"]

_CEF_HEADER = re.compile(r"^CEF:(?P<version>\d+)\|")
_LEEF_HEADER = re.compile(r"^LEEF:(?P<version>\d+(?:\.\d+)?)\|")
_EXTENSION_SPLIT = re.compile(r"(?<!\\)\s+(?=[\w.-]+=)")
_KV_PAIR = re.compile(r"^(?P<key>[\w.-]+)=(?P<value>.*)$", re.DOTALL)
_PROTOCOLS: Final[dict[str, str]] = {
    "6": "tcp",
    "17": "udp",
    "1": "icmp",
    "icmp": "icmp",
    "tcp": "tcp",
    "udp": "udp",
}


class CefParser:
    """Parser de líneas ``CEF:0|vendor|product|...|extension``."""

    name = "cef"

    def __init__(
        self,
        *,
        source_type: str = "cef",
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_lines: int = DEFAULT_MAX_LINES,
    ) -> None:
        if max_line_bytes < 1 or max_lines < 1:
            raise ValueError("Los límites deben ser >= 1.")
        self.source_type = source_type
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if not head or looks_binary(head):
            return 0.0
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
        if text.startswith("CEF:"):
            self.last_sniff_reason = "cabecera CEF"
            return 0.97
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            if not line.text.strip():
                continue
            event = self._parse_line(line.text)
            if event is not None:
                yield event

    def _parse_line(self, text: str) -> RawEvent | None:
        fields = _split_pipe_header(text, _CEF_HEADER, maxsplit=6)
        if fields is None or len(fields) < 7:
            return None
        version, vendor, product, device_version, signature, name, severity, *rest = fields
        extension_text = rest[0] if rest else ""
        extensions = parse_cef_extensions(extension_text)
        data: dict[str, Any] = {
            "cef_version": version,
            "device_vendor": vendor,
            "device_product": product,
            "device_version": device_version,
            "signature_id": signature,
            "name": name,
            "severity": severity,
            **extensions,
        }
        _apply_aliases(data)
        return event_from_mapping(
            data,
            parser=self.name,
            source_type=self.source_type,
            raw=text,
            fallback_message=name or signature,
        )


class LeefParser:
    """Parser de líneas ``LEEF:version|vendor|product|version|event|attrs``."""

    name = "leef"

    def __init__(
        self,
        *,
        source_type: str = "cef",
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_lines: int = DEFAULT_MAX_LINES,
    ) -> None:
        if max_line_bytes < 1 or max_lines < 1:
            raise ValueError("Los límites deben ser >= 1.")
        self.source_type = source_type
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if not head or looks_binary(head):
            return 0.0
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
        if text.startswith("LEEF:"):
            self.last_sniff_reason = "cabecera LEEF"
            return 0.97
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            if not line.text.strip():
                continue
            event = self._parse_line(line.text)
            if event is not None:
                yield event

    def _parse_line(self, text: str) -> RawEvent | None:
        fields = _split_pipe_header(text, _LEEF_HEADER, maxsplit=4)
        if fields is None or len(fields) < 5:
            return None
        version, vendor, product, device_version, event_id, *rest = fields
        extension_text = rest[0] if rest else ""
        delimiter = "\t"
        custom = re.match(r"^([^\w\s])(?=\w+=)", extension_text)
        if custom is not None:
            delimiter, extension_text = custom.group(1), extension_text[1:]
        elif "\t" not in extension_text and " " in extension_text and "=" in extension_text:
            delimiter = " "
        extensions = parse_leef_extensions(extension_text, delimiter=delimiter)
        data: dict[str, Any] = {
            "leef_version": version,
            "device_vendor": vendor,
            "device_product": product,
            "device_version": device_version,
            "event_id": event_id,
            **extensions,
        }
        _apply_aliases(data)
        return event_from_mapping(
            data,
            parser=self.name,
            source_type=self.source_type,
            raw=text,
            fallback_message=event_id,
        )


def parse_cef_extensions(text: str) -> dict[str, str]:
    """Parsea ``clave=valor`` respetando escapes y valores con espacios."""

    result: dict[str, str] = {}
    for chunk in _EXTENSION_SPLIT.split(text.strip()):
        match = _KV_PAIR.match(chunk)
        if match is None:
            continue
        result[match.group("key")] = _unescape(match.group("value"))
    return result


def parse_leef_extensions(text: str, *, delimiter: str = "\t") -> dict[str, str]:
    result: dict[str, str] = {}
    for chunk in text.strip().split(delimiter):
        match = _KV_PAIR.match(chunk.strip())
        if match is None:
            continue
        result[match.group("key")] = match.group("value")
    return result


def _split_pipe_header(text: str, pattern: re.Pattern[str], *, maxsplit: int) -> list[str] | None:
    match = pattern.match(text)
    if match is None:
        return None
    rest = text[match.end() :]
    parts = [_unescape_header(part) for part in _split_unescaped(rest, maxsplit)]
    return [match.group("version"), *parts]


def _unescape_header(value: str) -> str:
    return value.replace("\\|", "|").replace("\\\\", "\\")


def _split_unescaped(text: str, maxsplit: int) -> list[str]:
    """Divide por ``|`` ignorando los escapados con ``\\``."""

    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            current.append(char)
            escaped = True
            continue
        if char == "|" and len(parts) < maxsplit:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    parts.append("".join(current))
    return parts


def _unescape(value: str) -> str:
    return value.replace("\\=", "=").replace("\\n", "\n").replace("\\r", "\r").replace("\\\\", "\\")


def _apply_aliases(data: dict[str, Any]) -> None:
    """Copia alias CEF/LEEF a los nombres que entiende el mapper común."""

    aliases = {
        "src": "src_ip",
        "dst": "dst_ip",
        "spt": "src_port",
        "dpt": "dst_port",
        "proto": "protocol",
        "suser": "user_name",
        "dhost": "host",
        "shost": "host",
        "msg": "message",
        "act": "action",
        "cat": "category",
    }
    for source, target in aliases.items():
        if source in data and target not in data:
            data[target] = data[source]
    protocol = data.get("protocol")
    if protocol is not None:
        data["protocol"] = _PROTOCOLS.get(str(protocol).casefold(), str(protocol))
    severity = data.get("severity")
    if isinstance(severity, str) and severity.strip().isdigit():
        data["severity"] = int(severity)
