"""Extractor multi-tipo de indicadores (F4-01).

Un solo recorrido del texto propone candidatos para cada tipo; después se
resuelven solapamientos por prioridad (una URL no genera además un dominio o
una IP) y se valida cada valor con su parser real. El extractor es puro y
determinista: no toca red ni base de datos.
"""

from __future__ import annotations

import bisect
import ipaddress
from collections.abc import Iterable, Iterator
from urllib.parse import urlsplit

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.extractors import patterns
from forensic_core.intel.extractors.psl import PublicSuffixList
from forensic_core.intel.extractors.types import ExtractedIndicator, ExtractionOptions

__all__ = ["IocExtractor", "extract_iocs"]

_PRIORITY: dict[IoCType, int] = {
    IoCType.URL: 100,
    IoCType.EMAIL: 95,
    IoCType.JWT: 90,
    IoCType.REGISTRY: 85,
    IoCType.CVE: 80,
    IoCType.MD5: 75,
    IoCType.SHA1: 75,
    IoCType.SHA256: 75,
    IoCType.SHA512: 75,
    IoCType.MAC: 70,
    IoCType.IPV6: 65,
    IoCType.IPV4: 60,
    IoCType.USER_AGENT: 55,
    IoCType.DOMAIN: 10,
}

_HASH_TYPES: dict[int, IoCType] = {
    32: IoCType.MD5,
    40: IoCType.SHA1,
    64: IoCType.SHA256,
    128: IoCType.SHA512,
}

_URL_TRAILING = ".,;:!?)]}>'\""


class IocExtractor:
    """Extrae IPs, dominios, URLs, hashes, CVEs, registro, MAC, UA y JWT."""

    def __init__(
        self,
        *,
        options: ExtractionOptions | None = None,
        psl: PublicSuffixList | None = None,
    ) -> None:
        self._options = options or ExtractionOptions()
        self._psl = psl or PublicSuffixList.default()

    @property
    def options(self) -> ExtractionOptions:
        return self._options

    def extract(self, text: str) -> list[ExtractedIndicator]:
        """Devuelve los indicadores del texto ordenados por posición."""

        if not text:
            return []
        protected: list[tuple[int, int]] = []
        candidates: list[tuple[int, ExtractedIndicator]] = []
        candidates.extend(self._urls(text, protected))
        candidates.extend(self._emails(text, protected))
        if self._options.extract_jwt:
            candidates.extend(self._jwt(text))
        if self._options.extract_registry:
            candidates.extend(self._registry(text))
        candidates.extend(self._cves(text))
        candidates.extend(self._hashes(text))
        candidates.extend(self._macs(text))
        candidates.extend(self._ip_addresses(text))
        if self._options.extract_user_agents:
            candidates.extend(self._user_agents(text))
        candidates.extend(self._domains(text, protected))
        return _resolve(candidates)

    # -- extractores por tipo -------------------------------------------
    def _urls(
        self, text: str, protected: list[tuple[int, int]]
    ) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.URL_PATTERN.finditer(text):
            value = match.group(0).rstrip(_URL_TRAILING)
            if not value:
                continue
            end = match.start() + len(value)
            try:
                parsed = urlsplit(value)
            except ValueError:
                continue
            if parsed.scheme.lower() not in {"http", "https", "ftp"} or not parsed.hostname:
                continue
            protected.append((match.start(), end))
            if len(value) > self._options.max_value_length:
                continue
            yield _candidate(IoCType.URL, value, match.start(), end)

    def _emails(
        self, text: str, protected: list[tuple[int, int]]
    ) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.EMAIL_PATTERN.finditer(text):
            value = match.group(0)
            local, _, domain = value.partition("@")
            if (
                not local
                or local.startswith(".")
                or local.endswith(".")
                or ".." in local
                or len(value) > self._options.max_value_length
            ):
                continue
            if not self._psl.is_registrable(domain) and not self._is_allowlisted(domain):
                continue
            protected.append((match.start(), match.end()))
            yield _candidate(IoCType.EMAIL, value, match.start(), match.end())

    def _jwt(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.JWT_PATTERN.finditer(text):
            value = match.group(0)
            if len(value) <= self._options.max_value_length:
                yield _candidate(IoCType.JWT, value, match.start(), match.end())

    def _registry(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.REGISTRY_PATTERN.finditer(text):
            value = match.group(0).rstrip("\\")
            if 3 <= len(value) <= self._options.max_value_length:
                yield _candidate(IoCType.REGISTRY, value, match.start(), match.start() + len(value))

    def _cves(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.CVE_PATTERN.finditer(text):
            yield _candidate(IoCType.CVE, match.group(0).upper(), match.start(), match.end())

    def _hashes(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.HASH_PATTERN.finditer(text):
            value = match.group(0)
            ioc_type = _HASH_TYPES.get(len(value))
            if ioc_type is not None:
                yield _candidate(ioc_type, value.lower(), match.start(), match.end())

    def _macs(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.MAC_PATTERN.finditer(text):
            yield _candidate(IoCType.MAC, match.group(0), match.start(), match.end())

    def _ip_addresses(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for pattern, expected_version in (
            (patterns.IPV6_MAPPED_PATTERN, 6),
            (patterns.IPV6_PATTERN, 6),
            (patterns.IPV4_PATTERN, 4),
        ):
            for match in pattern.finditer(text):
                value = match.group(0)
                if len(value) > 64:
                    continue
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if address.version != expected_version:
                    continue
                ioc_type = IoCType.IPV6 if address.version == 6 else IoCType.IPV4
                yield _candidate(ioc_type, str(address), match.start(), match.end())

    def _user_agents(self, text: str) -> Iterator[tuple[int, ExtractedIndicator]]:
        for match in patterns.USER_AGENT_HEADER_PATTERN.finditer(text):
            value = match.group("ua").strip()
            if not value:
                continue
            raw = match.group("ua")
            start = match.start("ua") + (len(raw) - len(raw.lstrip()))
            yield _candidate(IoCType.USER_AGENT, value, start, start + len(value))
        for match in patterns.USER_AGENT_PATTERN.finditer(text):
            value = match.group(0).strip()
            if not value:
                continue
            if len(value) > self._options.max_value_length:
                continue
            yield _candidate(IoCType.USER_AGENT, value, match.start(), match.start() + len(value))

    def _domains(
        self, text: str, protected: list[tuple[int, int]]
    ) -> Iterator[tuple[int, ExtractedIndicator]]:
        spans = sorted(protected)
        for match in patterns.DOMAIN_PATTERN.finditer(text):
            value = match.group(0)
            lowered = value.lower()
            if len(value) > self._options.max_value_length:
                continue
            if len(lowered.split(".")) < self._options.min_domain_labels:
                continue
            if _inside_any(match.start(), match.end(), spans):
                continue
            if self._is_denylisted(lowered):
                continue
            if not self._psl.is_registrable(lowered) and not self._is_allowlisted(lowered):
                continue
            yield _candidate(IoCType.DOMAIN, lowered, match.start(), match.end())

    # -- helpers ---------------------------------------------------------
    def _is_allowlisted(self, domain: str) -> bool:
        value = domain.lower().rstrip(".")
        return any(
            value == allowed or value.endswith(f".{allowed}") for allowed in self._options.allowlist
        )

    def _is_denylisted(self, domain: str) -> bool:
        value = domain.lower().rstrip(".")
        return any(
            value == denied or value.endswith(f".{denied}") for denied in self._options.denylist
        )


def extract_iocs(
    text: str, *, options: ExtractionOptions | None = None
) -> list[ExtractedIndicator]:
    """Atajo funcional para extraer indicadores de un texto."""

    return IocExtractor(options=options).extract(text)


def _candidate(
    ioc_type: IoCType, value: str, start: int, end: int
) -> tuple[int, ExtractedIndicator]:
    return _PRIORITY[ioc_type], ExtractedIndicator(ioc_type, value, start, end)


def _inside_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    for span_start, span_end in spans:
        if span_start >= end:
            return False
        if start < span_end and span_start < end:
            return True
    return False


def _resolve(
    candidates: Iterable[tuple[int, ExtractedIndicator]],
) -> list[ExtractedIndicator]:
    ordered = sorted(
        candidates,
        key=lambda item: (-item[0], item[1].start, -(item[1].end - item[1].start)),
    )
    accepted: list[ExtractedIndicator] = []
    starts: list[int] = []
    for _, indicator in ordered:
        index = bisect.bisect_left(starts, indicator.start)
        if index > 0 and accepted[index - 1].end > indicator.start:
            continue
        if index < len(accepted) and accepted[index].start < indicator.end:
            continue
        accepted.insert(index, indicator)
        starts.insert(index, indicator.start)
    return accepted
