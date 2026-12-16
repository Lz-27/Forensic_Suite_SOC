"""Proveedor VirusTotal v3 (F4-06)."""

from __future__ import annotations

import base64
from datetime import datetime

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.providers.base import (
    BaseProvider,
    ProviderError,
    classify_score,
    dig,
)
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["VirusTotalProvider"]

_API = "https://www.virustotal.com/api/v3"

_PATHS = {
    IoCType.IPV4: "ip_addresses",
    IoCType.IPV6: "ip_addresses",
    IoCType.DOMAIN: "domains",
    IoCType.MD5: "files",
    IoCType.SHA1: "files",
    IoCType.SHA256: "files",
    IoCType.SHA512: "files",
}


class VirusTotalProvider(BaseProvider):
    name = "virustotal"
    supported = frozenset(_PATHS) | {IoCType.URL}

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        if ioc_type is IoCType.URL:
            identifier = base64.urlsafe_b64encode(value_norm.encode()).decode().rstrip("=")
            path = f"urls/{identifier}"
        else:
            path = f"{_PATHS[ioc_type]}/{value_norm}"
        return HttpRequest(
            method="GET",
            url=f"{_API}/{path}",
            headers={"x-apikey": self.api_key or "", "Accept": "application/json"},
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
        stats = dig(payload, "data", "attributes", "last_analysis_stats", default={})
        if not isinstance(stats, dict):
            raise ProviderError("VirusTotal: falta last_analysis_stats.")
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = malicious + suspicious + harmless + undetected
        score = (malicious + suspicious * 0.5) / total if total else 0.0
        return self._verdict(
            ioc_type,
            value_norm,
            fetched_at,
            malicious=malicious > 0,
            score=score,
            confidence=0.9 if total else 0.2,
            classification=classify_score(score),
            details={
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
            },
        )
