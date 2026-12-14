"""Enumeraciones y value objects compartidos del dominio (F2-01).

Se usan ``StrEnum`` para que la serialización a JSON/SQLite sea directa y
estable. El orden de severidad es explícito para poder comparar y puntuar sin
depender del orden alfabético.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Final

__all__ = [
    "SEVERITY_ORDER",
    "Outcome",
    "Severity",
    "SourceType",
]


class Severity(StrEnum):
    """Severidad normalizada de un evento, hallazgo o alerta."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """Peso comparable: mayor es más grave."""

        return SEVERITY_ORDER[self]


class Outcome(StrEnum):
    """Resultado observable de una acción registrada en el evento."""

    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class SourceType(StrEnum):
    """Formato/origen canónico de un evento."""

    SYSLOG = "syslog"
    EVTX = "evtx"
    JSON = "json"
    CSV = "csv"
    XML = "xml"
    APACHE = "apache"
    NGINX = "nginx"
    IIS = "iis"
    CEF = "cef"
    PCAP = "pcap"
    FIREWALL = "firewall"
    OS_ARTIFACT = "os_artifact"
    PLAINTEXT = "plaintext"
    UNKNOWN = "unknown"


SEVERITY_ORDER: Final[dict[Severity, int]] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
