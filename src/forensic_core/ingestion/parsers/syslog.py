"""Parser Syslog RFC 3164 y RFC 5424 (F3-04).

Se extrae PRI, severidad/facility, host, aplicación, PID, MSGID y datos
estructurados. RFC 3164 no incluye año: se infiere el año actual (configurable)
y se marca en ``fields`` para que la timeline pueda advertirlo.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Final
from zoneinfo import ZoneInfo

from forensic_core.ingestion.parsers._fields import infer_outcome, infer_severity
from forensic_core.ingestion.parsers._textio import (
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_LINES,
    iter_text_lines,
)
from forensic_core.ingestion.sniffer import looks_binary
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["SyslogParser"]

_RFC5424_HEAD = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s*"
)
_RFC3164_HEAD = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?:(?P<tag>[^:\s\[]+)(?:\[(?P<procid>\d+)\])?:\s?)?"
    r"(?P<msg>.*)$",
    re.DOTALL,
)
_PRI_PREFIX = re.compile(r"^<(?P<pri>\d{1,3})>")
_FROM_PORT = re.compile(
    r"\bfrom\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d{1,5})",
    re.IGNORECASE,
)
_USER = re.compile(r"\b(?:for|user)\s+(?:invalid user\s+)?(?P<user>[A-Za-z0-9._\\-]+)")
_RFC3164_TS = "%b %d %H:%M:%S"

_SEVERITY_BY_CODE: Final[tuple[str, ...]] = (
    "critical",  # 0 emergency
    "critical",  # 1 alert
    "critical",  # 2 critical
    "high",  # 3 error
    "medium",  # 4 warning
    "low",  # 5 notice
    "info",  # 6 informational
    "info",  # 7 debug
)
_FACILITIES: Final[tuple[str, ...]] = (
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "audit",
    "alert",
    "clock",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
)
_SEVERITY_RANK: Final[dict[str, int]] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class SyslogParser:
    """Parser tolerante de syslog con soporte de ambos RFC."""

    name = "syslog"

    def __init__(
        self,
        *,
        source_type: str = "syslog",
        year: int | None = None,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_lines: int = DEFAULT_MAX_LINES,
        timezone: str = "UTC",
    ) -> None:
        if year is not None and not 1970 <= year <= 9999:
            raise ValueError("year fuera de rango.")
        if max_line_bytes < 1 or max_lines < 1:
            raise ValueError("Los límites deben ser >= 1.")
        self.source_type = source_type
        self.year = year
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines
        self.timezone = ZoneInfo(timezone)
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if not head or looks_binary(head):
            return 0.0
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
        first = text.splitlines()[0] if text else ""
        if not _PRI_PREFIX.match(first):
            return 0.0
        if _RFC5424_HEAD.match(first):
            self.last_sniff_reason = "syslog RFC 5424"
            return 0.98
        if _RFC3164_HEAD.match(first):
            self.last_sniff_reason = "syslog RFC 3164"
            return 0.95
        self.last_sniff_reason = "prefijo PRI"
        return 0.6

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            if not line.text.strip():
                continue
            event = self._parse_line(line.text, line.number)
            if event is not None:
                yield event

    def _parse_line(self, text: str, line_number: int) -> RawEvent | None:
        try:
            if _RFC5424_HEAD.match(text) is not None:
                return self._parse_rfc5424(text, line_number)
            match = _RFC3164_HEAD.match(text)
            if match is not None:
                return self._parse_rfc3164(text, match, line_number)
            pri_match = _PRI_PREFIX.match(text)
            if pri_match is None:
                return None
            pri = _validate_pri(pri_match.group("pri"))
            message = text[pri_match.end() :].strip()
        except ValueError:
            return None
        return self._build(
            text=text,
            line_number=line_number,
            pri=pri,
            ts_raw=None,
            host=None,
            message=message,
            fields={"rfc": "unknown"},
        )

    def _parse_rfc5424(self, text: str, line_number: int) -> RawEvent:
        head = _RFC5424_HEAD.match(text)
        if head is None:  # pragma: no cover - el llamador ya valid? el patr?n
            raise ValueError("Cabecera RFC 5424 inv?lida.")
        pri = _validate_pri(head.group("pri"))
        rest = text[head.end() :]
        structured, message = _split_structured_data(rest)
        ts_raw = None if head.group("ts") == "-" else head.group("ts")
        fields: dict[str, object] = {
            "rfc": "5424",
            "version": int(head.group("version")),
            "app": head.group("app"),
            "procid": head.group("procid"),
            "msgid": head.group("msgid"),
        }
        if structured:
            fields["structured_data"] = structured
        return self._build(
            text=text,
            line_number=line_number,
            pri=pri,
            ts_raw=ts_raw,
            host=_none_if_dash(head.group("host")),
            message=message,
            fields=fields,
        )

    def _parse_rfc3164(self, text: str, match: re.Match[str], line_number: int) -> RawEvent:
        pri = _validate_pri(match.group("pri"))
        ts_raw = _normalize_rfc3164_timestamp(match.group("ts"), self.year, self.timezone)
        fields: dict[str, object] = {"rfc": "3164", "year_inferred": True}
        app = match.group("tag")
        procid = match.group("procid")
        if app:
            fields["app"] = app
        if procid:
            fields["procid"] = procid
        return self._build(
            text=text,
            line_number=line_number,
            pri=pri,
            ts_raw=ts_raw,
            host=match.group("host"),
            message=match.group("msg").strip(),
            fields=fields,
        )

    def _build(
        self,
        *,
        text: str,
        line_number: int,
        pri: int,
        ts_raw: str | None,
        host: str | None,
        message: str,
        fields: dict[str, object],
    ) -> RawEvent:
        severity_code = pri % 8
        facility_code = pri // 8
        severity = _SEVERITY_BY_CODE[severity_code]
        folded = message.casefold()
        keyword_severity = infer_severity(folded)
        if keyword_severity is not None and (
            _SEVERITY_RANK[keyword_severity] > _SEVERITY_RANK[severity]
        ):
            severity = keyword_severity
        src_ip, src_port = _extract_from(message)
        user = _extract_user(message)
        fields.update(
            {
                "pri": pri,
                "facility": _FACILITIES[facility_code]
                if facility_code < len(_FACILITIES)
                else facility_code,
                "severity_code": severity_code,
                "line_no": line_number,
            }
        )
        return RawEvent(
            parser=self.name,
            message=message,
            raw=text,
            source_type=self.source_type,
            ts_raw=ts_raw,
            host=host,
            user_name=user,
            src_ip=src_ip,
            src_port=src_port,
            protocol="tcp" if "ssh" in folded or "sshd" in folded else None,
            outcome=infer_outcome(folded),
            severity=severity,
            fields=fields,
        )


def _validate_pri(value: str) -> int:
    pri = int(value)
    if not 0 <= pri <= 191:
        raise ValueError(f"PRI fuera de rango: {pri}")
    return pri


def _none_if_dash(value: str) -> str | None:
    return None if value == "-" else value


def _split_structured_data(rest: str) -> tuple[str, str]:
    """Separa los datos estructurados (si existen) del mensaje."""

    text = rest.lstrip()
    if not text:
        return "", ""
    if text.startswith("-"):
        return "", text[1:].strip()
    if not text.startswith("["):
        return "", text
    index = 0
    while index < len(text) and text[index] == "[":
        depth = 0
        while index < len(text):
            char = text[index]
            if char == "[":
                depth += 1
            elif char == "]" and text[index - 1] != "\\":
                depth -= 1
                if depth == 0:
                    index += 1
                    break
            index += 1
        else:
            return text, ""
    return text[:index], text[index:].lstrip()


def _normalize_rfc3164_timestamp(value: str, year: int | None, tz: ZoneInfo) -> str:
    resolved_year = year or datetime.now(tz=tz).year
    moment = datetime.strptime(f"{resolved_year} {value}", f"%Y {_RFC3164_TS}")
    return moment.replace(tzinfo=tz).isoformat()


def _extract_from(message: str) -> tuple[str | None, int | None]:
    match = _FROM_PORT.search(message)
    if match is None:
        return None, None
    return match.group("ip"), int(match.group("port"))


def _extract_user(message: str) -> str | None:
    match = _USER.search(message)
    return match.group("user") if match else None
