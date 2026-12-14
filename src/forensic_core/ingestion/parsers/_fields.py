"""Mapeo tolerante de diccionarios a ``RawEvent`` (F3-03).

Los formatos estructurados usan nombres de campo distintos (``@timestamp``,
``TimeGenerated``, ``src``, ``client_ip``…). Este módulo resuelve alias, aplana
rutas con puntos y delega la validación final al normalizador de F2.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, Final

from forensic_core.ports.parsing import RawEvent

__all__ = [
    "event_from_mapping",
    "infer_outcome",
    "infer_severity",
    "normalize_outcome",
    "normalize_severity",
    "pick",
    "resolve_path",
]

_TS_KEYS: Final[tuple[str, ...]] = (
    "ts",
    "timestamp",
    "@timestamp",
    "time",
    "datetime",
    "date",
    "event_time",
    "eventtime",
    "TimeGenerated",
    "utc_time",
    "created_at",
)
_HOST_KEYS: Final[tuple[str, ...]] = (
    "host",
    "hostname",
    "computer",
    "device",
    "src_host",
    "source_host",
)
_USER_KEYS: Final[tuple[str, ...]] = (
    "user.name",
    "user",
    "username",
    "user_name",
    "user.name",
    "account",
    "account_name",
    "TargetUserName",
    "SubjectUserName",
    "cs-username",
)
_SRC_IP_KEYS: Final[tuple[str, ...]] = (
    "src_ip",
    "source_ip",
    "src",
    "srcip",
    "client_ip",
    "ip_src",
    "IpAddress",
    "SourceIp",
    "c-ip",
)
_DST_IP_KEYS: Final[tuple[str, ...]] = (
    "dst_ip",
    "destination_ip",
    "dst",
    "dstip",
    "server_ip",
    "ip_dst",
    "DestinationIp",
)
_SRC_PORT_KEYS: Final[tuple[str, ...]] = ("src_port", "source_port", "sport", "SrcPort")
_DST_PORT_KEYS: Final[tuple[str, ...]] = ("dst_port", "destination_port", "dport", "DstPort")
_PROTOCOL_KEYS: Final[tuple[str, ...]] = ("protocol", "proto", "transport", "app_protocol")
_ACTION_KEYS: Final[tuple[str, ...]] = ("action", "event_action", "Activity", "act")
_OUTCOME_KEYS: Final[tuple[str, ...]] = ("outcome", "result", "status", "disposition")
_MESSAGE_KEYS: Final[tuple[str, ...]] = (
    "message",
    "msg",
    "Message",
    "event",
    "description",
    "summary",
    "text",
    "details",
)
_SEVERITY_KEYS: Final[tuple[str, ...]] = (
    "severity",
    "level",
    "loglevel",
    "priority",
    "risk",
    "SeverityText",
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

_SEVERITY_ALIASES: Final[dict[str, str]] = {
    "critical": "critical",
    "crit": "critical",
    "critico": "critical",
    "crítico": "critical",
    "fatal": "critical",
    "emerg": "critical",
    "emergency": "critical",
    "alert": "critical",
    "high": "high",
    "error": "high",
    "err": "high",
    "major": "high",
    "medium": "medium",
    "warning": "medium",
    "warn": "medium",
    "notice": "low",
    "low": "low",
    "minor": "low",
    "info": "info",
    "information": "info",
    "debug": "info",
    "trace": "info",
}
_OUTCOME_ALIASES: Final[dict[str, str]] = {
    "success": "success",
    "succeeded": "success",
    "ok": "success",
    "allowed": "success",
    "accept": "success",
    "accepted": "success",
    "failure": "failure",
    "failed": "failure",
    "error": "failure",
    "denied": "failure",
    "deny": "failure",
    "refused": "failure",
    "blocked": "failure",
}


def resolve_path(mapping: Mapping[str, Any], path: str) -> Any:
    """Resuelve ``a.b.c`` sobre diccionarios anidados."""

    current: Any = mapping
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def pick(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    """Devuelve el primer valor no vacío de una lista de alias."""

    for key in keys:
        value = resolve_path(mapping, key)
        if value is not None and value != "":
            return value
    return None


def normalize_severity(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        score = float(value)
        if 0 <= score <= 10:  # escala CEF/ArcSight y 0-10 genérica
            if score >= 9:
                return "critical"
            if score >= 7:
                return "high"
            if score >= 4:
                return "medium"
            if score > 0:
                return "low"
            return "info"
        return None
    text = str(value).strip().casefold()
    return _SEVERITY_ALIASES.get(text)


def normalize_outcome(value: Any) -> str | None:
    if value is None:
        return None
    return _OUTCOME_ALIASES.get(str(value).strip().casefold())


def _coerce_port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def event_from_mapping(
    data: Mapping[str, Any],
    *,
    parser: str,
    source_type: str,
    raw: str | None = None,
    fallback_message: str | None = None,
) -> RawEvent:
    """Construye un ``RawEvent`` resolviendo alias y conservando el original."""

    message = pick(data, _MESSAGE_KEYS)
    if message is None:
        message = fallback_message
    if message is None:
        message = json.dumps(dict(data), ensure_ascii=False, default=str)
    elif not isinstance(message, str):
        message = json.dumps(message, ensure_ascii=False, default=str)

    return RawEvent(
        parser=parser,
        message=str(message),
        raw=raw if raw is not None else json.dumps(dict(data), ensure_ascii=False, default=str),
        source_type=source_type,
        ts_raw=_as_text(pick(data, _TS_KEYS)),
        host=_as_text(pick(data, _HOST_KEYS)),
        user_name=_as_text(pick(data, _USER_KEYS)),
        src_ip=_as_text(pick(data, _SRC_IP_KEYS)),
        dst_ip=_as_text(pick(data, _DST_IP_KEYS)),
        src_port=_coerce_port(pick(data, _SRC_PORT_KEYS)),
        dst_port=_coerce_port(pick(data, _DST_PORT_KEYS)),
        protocol=_as_text(pick(data, _PROTOCOL_KEYS)),
        action=_as_text(pick(data, _ACTION_KEYS)),
        outcome=normalize_outcome(pick(data, _OUTCOME_KEYS)),
        severity=normalize_severity(pick(data, _SEVERITY_KEYS)),
        fields=dict(data),
    )


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, Mapping | list | tuple):
        return json.dumps(value, ensure_ascii=False, default=str)
    return str(value)


def infer_outcome(text: str) -> str | None:
    """Infiere el resultado a partir de palabras clave del mensaje."""

    folded = text.casefold()
    if _FAILURE_RE.search(folded):
        return "failure"
    if _SUCCESS_RE.search(folded):
        return "success"
    return None


def infer_severity(text: str) -> str | None:
    """Infiere una severidad conservadora a partir de palabras clave."""

    folded = text.casefold()
    for pattern, severity in _SEVERITY_HINTS:
        if pattern.search(folded):
            return severity
    return None
