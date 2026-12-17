"""Proveedor AlienVault OTX (F4-06)."""

from __future__ import annotations

from datetime import datetime

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.providers.base import BaseProvider, dig
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["OtxProvider"]

_SECTIONS = {
    IoCType.IPV4: "IPv4",
    IoCType.IPV6: "IPv6",
    IoCType.DOMAIN: "domain",
    IoCType.URL: "url",
    IoCType.MD5: "file",
    IoCType.SHA1: "file",
    IoCType.SHA256: "file",
    IoCType.SHA512: "file",
}


class OtxProvider(BaseProvider):
    name = "otx"
    supported = frozenset(_SECTIONS)

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        return HttpRequest(
            method="GET",
            url=f"https://otx.alienvault.com/api/v1/indicators/{_SECTIONS[ioc_type]}/{value_norm}/general",
            headers={"X-OTX-API-KEY": self.api_key or "", "Accept": "application/json"},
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
        count = int(dig(payload, "pulse_info", "count", default=0) or 0)
        score = min(count / 10, 1.0)
        if count >= 5:
            classification = "malicious"
        elif count > 0:
            classification = "suspicious"
        else:
            classification = "unknown"
        return self._verdict(
            ioc_type,
            value_norm,
            fetched_at,
            malicious=count > 0,
            score=score,
            confidence=0.7,
            classification=classification,
            details={"pulse_count": count},
        )
