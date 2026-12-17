"""Normalización, deduplicación y ventana temporal de IoCs (F4-03).

La identidad lógica de un indicador es ``(case_id, type, value_norm)``, igual
que la restricción ``UNIQUE`` de la tabla ``iocs``. ``value`` conserva la
primera forma observada; ``value_norm`` es la forma canónica usada para
comparar y enriquecer.
"""

from __future__ import annotations

import contextlib
import ipaddress
from collections.abc import Iterable
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.intel.defang import refang
from forensic_core.intel.extractors.types import ExtractedIndicator

__all__ = ["IocNormalizer", "normalize_iocs", "normalize_value", "unique_key"]

_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ftps": 990}

_HIVES = {
    "HKEY_LOCAL_MACHINE": "HKLM",
    "HKEY_CURRENT_USER": "HKCU",
    "HKEY_CLASSES_ROOT": "HKCR",
    "HKEY_USERS": "HKU",
    "HKEY_CURRENT_CONFIG": "HKCC",
}

_HASH_TYPES = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256, IoCType.SHA512})


class IocNormalizer:
    """Canoniza valores y consolida ocurrencias en objetos ``IoC``."""

    def normalize(self, ioc_type: IoCType, value: str) -> str:
        """Devuelve ``value_norm`` o lanza ``ValueError`` si no es válido."""

        return normalize_value(ioc_type, value)

    def consolidate(
        self,
        indicators: Iterable[ExtractedIndicator],
        *,
        case_id: int,
        observed_at: datetime | None = None,
    ) -> list[IoC]:
        """Agrupa por clave única y cuenta ocurrencias en una sola pasada."""

        moment = _utc(observed_at or datetime.now(UTC))
        merged: dict[tuple[IoCType, str], IoC] = {}
        for indicator in indicators:
            value_norm = self.normalize(indicator.type, indicator.value)
            key = (indicator.type, value_norm)
            existing = merged.get(key)
            if existing is None:
                merged[key] = IoC(
                    case_id=case_id,
                    type=indicator.type,
                    value=indicator.value,
                    value_norm=value_norm,
                    first_seen=moment,
                    last_seen=moment,
                    count=1,
                )
                continue
            existing.observe(moment)
        return list(merged.values())


def normalize_value(ioc_type: IoCType, value: str) -> str:
    """Normaliza un valor según su tipo; lanza ``ValueError`` si no es válido."""

    raw = refang(value.strip())
    if not raw:
        raise ValueError("El valor del indicador está vacío.")

    if ioc_type in {IoCType.IPV4, IoCType.IPV6}:
        address = ipaddress.ip_address(raw)
        expected = 4 if ioc_type is IoCType.IPV4 else 6
        if address.version != expected:
            raise ValueError(f"{raw!r} no es una IPv{expected}.")
        return str(address)

    if ioc_type is IoCType.DOMAIN:
        return _normalize_domain(raw)

    if ioc_type is IoCType.URL:
        return _normalize_url(raw)

    if ioc_type is IoCType.EMAIL:
        local, separator, domain = raw.rpartition("@")
        if not separator or not local or not domain:
            raise ValueError(f"{raw!r} no es un correo válido.")
        return f"{local}@{_normalize_domain(domain)}"

    if ioc_type in _HASH_TYPES:
        candidate = raw.lower()
        if any(char not in "0123456789abcdef" for char in candidate):
            raise ValueError(f"{raw!r} no es un hash hexadecimal.")
        return candidate

    if ioc_type is IoCType.CVE:
        candidate = raw.upper()
        _validate_cve(candidate)
        return candidate

    if ioc_type is IoCType.MAC:
        return _normalize_mac(raw)

    if ioc_type is IoCType.REGISTRY:
        return _normalize_registry(raw)

    if ioc_type is IoCType.USER_AGENT:
        return " ".join(raw.split())

    return raw


def unique_key(case_id: int, ioc_type: IoCType, value_norm: str) -> tuple[int, IoCType, str]:
    """Clave única usada por el repositorio y el caso de uso de enriquecimiento."""

    if case_id < 1:
        raise ValueError("case_id debe ser >= 1.")
    return (case_id, ioc_type, value_norm)


def normalize_iocs(
    indicators: Iterable[ExtractedIndicator],
    *,
    case_id: int,
    observed_at: datetime | None = None,
) -> list[IoC]:
    """Atajo funcional de ``IocNormalizer.consolidate``."""

    return IocNormalizer().consolidate(indicators, case_id=case_id, observed_at=observed_at)


def _normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".").lower()
    if not candidate or candidate.startswith(".") or ".." in candidate:
        raise ValueError(f"{value!r} no es un dominio válido.")
    with contextlib.suppress(UnicodeError):
        candidate = candidate.encode("idna").decode("ascii")
    if len(candidate) > 253 or any(len(label) > 63 for label in candidate.split(".")):
        raise ValueError(f"{value!r} no es un dominio válido.")
    return candidate


def _normalize_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{value!r} no es una URL válida.") from exc
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if scheme not in _DEFAULT_PORTS or not host:
        raise ValueError(f"{value!r} no es una URL absoluta soportada.")
    if port is not None and port == _DEFAULT_PORTS[scheme]:
        port = None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def _normalize_mac(value: str) -> str:
    digits = value.replace(":", "").replace("-", "").replace(".", "")
    if len(digits) != 12 or any(char not in "0123456789abcdefABCDEF" for char in digits):
        raise ValueError(f"{value!r} no es una MAC válida.")
    lowered = digits.lower()
    return ":".join(lowered[index : index + 2] for index in range(0, 12, 2))


def _normalize_registry(value: str) -> str:
    candidate = value.strip().replace("/", "\\")
    hive, separator, rest = candidate.partition("\\")
    if not separator or not rest:
        raise ValueError(f"{value!r} no es una ruta de registro válida.")
    hive = _HIVES.get(hive.upper(), hive.upper())
    return f"{hive}\\{rest.upper()}"


def _validate_cve(value: str) -> None:
    year, separator, number = value.removeprefix("CVE-").partition("-")
    if not value.startswith("CVE-") or not separator or not year.isdigit() or not number.isdigit():
        raise ValueError(f"{value!r} no es un CVE válido.")


def _utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)
