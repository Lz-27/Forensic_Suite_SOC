"""Parsers de firewall: netfilter/iptables y pfSense filterlog (F3-05).

Netfilter registra eventos del kernel como una secuencia de ``CLAVE=valor``::

    IN=eth0 OUT= MAC=... SRC=10.0.0.5 DST=10.0.0.9 LEN=60 PROTO=TCP SPT=51234 DPT=22

pfSense/OPNsense exportan ``filterlog`` en CSV con posición fija. Este parser
valida el número mínimo de columnas antes de mapear para no confundir otros CSV.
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

__all__ = ["NetfilterParser", "PfSenseFilterlogParser"]

_NETFILTER_KV = re.compile(r"(?P<key>[A-Z][A-Z0-9_]*)=(?P<value>\S*)")
_NETFILTER_PROTOCOLS: Final[dict[str, str]] = {
    "TCP": "tcp",
    "UDP": "udp",
    "ICMP": "icmp",
    "ICMPV6": "icmpv6",
}
_PFSENSE_HEADERS: Final[tuple[str, ...]] = (
    "rule",
    "subrule",
    "anchor",
    "tracker",
    "action",
    "direction",
    "ip_version",
    "tos",
    "ecn",
    "ttl",
    "id",
    "offset",
    "flags",
    "proto_id",
    "proto",
    "length",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
)
_PFSENSE_ACTIONS: Final[tuple[str, ...]] = ("pass", "block", "reject", "match")
_PFSENSE_ALLOWED: Final[tuple[str, ...]] = ("pass", "match")
_PFSENSE_ACTION_INDEX = 4


class NetfilterParser:
    """Parser de líneas netfilter/iptables exportadas como clave=valor."""

    name = "firewall.netfilter"

    def __init__(
        self,
        *,
        source_type: str = "firewall",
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
        values = _netfilter_pairs(first)
        if {"SRC", "DST", "PROTO"} <= values.keys():
            self.last_sniff_reason = "clave=valor netfilter"
            return 0.88
        return 0.0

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
        values = _netfilter_pairs(text)
        if not {"SRC", "DST"} <= values.keys():
            return None
        protocol = values.get("PROTO") or values.get("PROTOCOL")
        src_port = _to_port(values.get("SPT"))
        dst_port = _to_port(values.get("DPT"))
        action = values.get("ACTION")
        message = _netfilter_message(values)
        return RawEvent(
            parser=self.name,
            message=message,
            raw=text,
            source_type=self.source_type,
            src_ip=values.get("SRC") or None,
            dst_ip=values.get("DST") or None,
            src_port=src_port,
            dst_port=dst_port,
            protocol=_NETFILTER_PROTOCOLS.get((protocol or "").upper()),
            action=action,
            outcome=_firewall_outcome(action, values.get("DROP")),
            severity="medium" if values.get("DROP") or values.get("REJECT") else "info",
            fields={**values, "line_no": line_number},
        )


class PfSenseFilterlogParser:
    """Parser del CSV ``filterlog`` de pfSense/OPNsense."""

    name = "firewall.pfsense"

    def __init__(
        self,
        *,
        source_type: str = "firewall",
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
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("filterlog:"):
                stripped = stripped[len("filterlog:") :].strip()
            columns = stripped.split(",")
            if len(columns) >= len(_PFSENSE_HEADERS) and (
                columns[_PFSENSE_ACTION_INDEX].strip() in _PFSENSE_ACTIONS
            ):
                self.last_sniff_reason = "CSV filterlog pfSense"
                return 0.9
            return 0.0
        return 0.0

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
        stripped = text.strip()
        if stripped.startswith("filterlog:"):
            stripped = stripped[len("filterlog:") :].strip()
        columns = stripped.split(",")
        if len(columns) < len(_PFSENSE_HEADERS):
            return None
        action_value = columns[_PFSENSE_ACTION_INDEX].strip()
        if action_value not in _PFSENSE_ACTIONS:
            return None
        data = dict(zip(_PFSENSE_HEADERS, (value.strip() for value in columns), strict=False))
        protocol = data.get("proto") or None
        return RawEvent(
            parser=self.name,
            message=(
                f"{action_value} {protocol or '-'} "
                f"{data.get('src_ip')}:{data.get('src_port')} -> "
                f"{data.get('dst_ip')}:{data.get('dst_port')}"
            ),
            raw=text,
            source_type=self.source_type,
            src_ip=data.get("src_ip") or None,
            dst_ip=data.get("dst_ip") or None,
            src_port=_to_port(data.get("src_port")),
            dst_port=_to_port(data.get("dst_port")),
            protocol=_NETFILTER_PROTOCOLS.get(protocol.upper()) if protocol else None,
            action=action_value,
            outcome=_pfsense_outcome(action_value),
            severity="medium" if action_value in {"block", "reject"} else "info",
            fields={**data, "line_no": line_number},
        )


def _netfilter_pairs(line: str) -> dict[str, str]:
    return {match.group("key"): match.group("value") for match in _NETFILTER_KV.finditer(line)}


def _netfilter_message(values: dict[str, str]) -> str:
    protocol = values.get("PROTO") or values.get("PROTOCOL") or "-"
    src = values.get("SRC", "-")
    dst = values.get("DST", "-")
    spt = values.get("SPT")
    dpt = values.get("DPT")
    source = f"{src}:{spt}" if spt else src
    destination = f"{dst}:{dpt}" if dpt else dst
    return f"{protocol} {source} -> {destination}"


def _pfsense_outcome(action: str) -> str | None:
    if action in _PFSENSE_ALLOWED:
        return "success"
    if action in {"block", "reject"}:
        return "failure"
    return None


def _to_port(value: str | None) -> int | None:
    if value is None or not value.isdigit():
        return None
    port = int(value)
    return port if 0 <= port <= 65535 else None


def _firewall_outcome(action: str | None, dropped: str | None) -> str | None:
    if action is not None:
        folded = action.casefold()
        if folded in {"drop", "block", "reject", "deny"}:
            return "failure"
        if folded in {"accept", "allow", "pass"}:
            return "success"
    if dropped is not None:
        return "failure"
    return None
