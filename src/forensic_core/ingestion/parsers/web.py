"""Parsers de logs web: Apache/Nginx combinado e IIS W3C (F3-05).

El formato combinado de Apache es el estándar de facto también para Nginx:

``127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.0" 200 2326
"http://ref" "Mozilla/5.0"``

IIS usa W3C Extended Log File Format: cabeceras ``#Fields:`` que definen las
columnas y líneas posteriores separadas por espacios. ``#`` introduce
directivas y no se procesa como registro.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from forensic_core.ingestion.parsers._fields import event_from_mapping
from forensic_core.ingestion.parsers._textio import (
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_LINES,
    iter_text_lines,
)
from forensic_core.ingestion.sniffer import looks_binary
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["ApacheAccessParser", "IisW3cParser"]

_COMBINED = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)\s*"
    r'(?:"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)
_HTTP_VERSION = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+$")
_DSHOT = re.compile(r"^#Fields:\s*(?P<fields>.+)$")
_QUOTED = re.compile(r'"([^"]*)"|(\S+)')


class ApacheAccessParser:
    """Parser de access logs Apache/Nginx en formato combinado o común."""

    name = "apache"

    def __init__(
        self,
        *,
        source_type: str = "apache",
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
        first = next((line for line in text.splitlines() if line.strip()), "")
        if _COMBINED.match(first):
            self.last_sniff_reason = "log combinado Apache/Nginx"
            return 0.92
        if first.count(" ") >= 5 and ('"] "' in first or " - - [" in first):
            self.last_sniff_reason = "posible access log"
            return 0.7
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            if not line.text.strip():
                continue
            match = _COMBINED.match(line.text)
            if match is None:
                continue
            yield self._record(match, line.text, line.number)

    def _record(self, match: re.Match[str], raw: str, line_number: int) -> RawEvent:
        status = int(match.group("status"))
        request = match.group("request")
        method = path = None
        version_match = _HTTP_VERSION.match(request)
        if version_match is not None:
            method = version_match.group("method")
            path = version_match.group("path")
        size = match.group("size")
        user = match.group("user")
        if user == "-":
            user = ""
        referer = match.group("referer")
        agent = match.group("agent")
        data: dict[str, object] = {
            "src_ip": match.group("ip"),
            "user": user,
            "ts": match.group("ts"),
            "request": request,
            "method": method,
            "path": path,
            "status": status,
            "size": None if size == "-" else int(size),
            "referer": None if referer in (None, "-", "") else referer,
            "user_agent": None if agent in (None, "-", "") else agent,
            "line_no": line_number,
        }
        outcome = "failure" if status >= 400 else "success"
        data["outcome"] = outcome
        return event_from_mapping(
            data,
            parser=self.name,
            source_type=self.source_type,
            raw=raw,
            fallback_message=f"{method or '-'} {path or request} -> {status}",
        )


class IisW3cParser:
    """Parser del formato W3C Extended de IIS (y otros servidores compatibles)."""

    name = "iis"

    def __init__(
        self,
        *,
        source_type: str = "iis",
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
        if "#Software: Microsoft Internet Information Services" in text:
            self.last_sniff_reason = "cabecera IIS"
            return 0.95
        if _DSHOT.search(text):
            self.last_sniff_reason = "directiva #Fields W3C"
            return 0.9
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        fields: list[str] = []
        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            text = line.text.strip()
            if not text:
                continue
            header = _DSHOT.match(text)
            if header is not None:
                fields = header.group("fields").split()
                continue
            if text.startswith("#"):
                continue
            if not fields:
                continue
            values = _split_w3c(text)
            if len(values) != len(fields):
                continue
            data: dict[str, object] = dict(zip(fields, values, strict=False))
            data["line_no"] = line.number
            date = data.get("date")
            clock = data.get("time")
            if date and clock:
                data["ts"] = f"{date}T{clock}Z"
            status = _status_code(data.get("sc-status"))
            if status is not None:
                data["outcome"] = "failure" if status >= 400 else "success"
            yield event_from_mapping(
                data,
                parser=self.name,
                source_type=self.source_type,
                raw=line.text,
                fallback_message=_iis_message(data),
            )


def _split_w3c(line: str) -> list[str]:
    values: list[str] = []
    for quoted, bare in _QUOTED.findall(line):
        value = quoted or bare
        if value == "-":
            values.append("")
        else:
            values.append(value)
    return values


def _iis_message(data: dict[str, object]) -> str:
    method = data.get("cs-method") or "-"
    uri = data.get("cs-uri-stem") or data.get("cs-uri-query") or "-"
    status = data.get("sc-status") or "-"
    return f"{method} {uri} -> {status}"


def _status_code(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None
