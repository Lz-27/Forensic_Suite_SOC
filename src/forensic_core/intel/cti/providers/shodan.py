"""Proveedor Shodan (F4-06)."""

from __future__ import annotations

from datetime import datetime

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.providers.base import BaseProvider
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["ShodanProvider"]


class ShodanProvider(BaseProvider):
    name = "shodan"
    supported = frozenset({IoCType.IPV4, IoCType.IPV6})

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        return HttpRequest(
            method="GET",
            url=f"https://api.shodan.io/shodan/host/{value_norm}",
            headers={"Accept": "application/json"},
            params={"key": self.api_key or ""},
        )

    def parse(
        self,
        ioc_type: IoCType,
        value_norm: str,
        response: HttpResponse,
        *,
        fetched_at: datetime,
    ) -> ProviderVerdict:
        payload = response.json()
        if not isinstance(payload, dict):
            payload = {}
        vulnerabilities = payload.get("vulns") or {}
        vuln_ids = tuple(sorted(vulnerabilities)) if isinstance(vulnerabilities, dict) else ()
        ports = payload.get("ports") or []
        tags = payload.get("tags") or []
        score = min(len(vuln_ids) / 3, 1.0)
        if not vuln_ids and isinstance(tags, list) and tags:
            score = 0.3
        return self._verdict(
            ioc_type,
            value_norm,
            fetched_at,
            malicious=bool(vuln_ids),
            score=score,
            confidence=0.6,
            classification="suspicious" if score > 0 else "unknown",
            details={
                "ports": list(ports) if isinstance(ports, list) else [],
                "vulns": list(vuln_ids),
                "os": payload.get("os"),
                "org": payload.get("org"),
                "tags": list(tags) if isinstance(tags, list) else [],
            },
            tags=tuple(str(tag) for tag in tags) if isinstance(tags, list) else (),
        )
