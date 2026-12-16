"""Proveedor AbuseIPDB v2 (F4-06)."""

from __future__ import annotations

from datetime import datetime

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.providers.base import (
    BaseProvider,
    ProviderError,
    dig,
)
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["AbuseIPDBProvider"]


class AbuseIPDBProvider(BaseProvider):
    name = "abuseipdb"
    supported = frozenset({IoCType.IPV4, IoCType.IPV6})

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        return HttpRequest(
            method="GET",
            url="https://api.abuseipdb.com/api/v2/check",
            headers={"Key": self.api_key or "", "Accept": "application/json"},
            params={"ipAddress": value_norm, "maxAgeInDays": "90"},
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
        data = dig(payload, "data", default={})
        if not isinstance(data, dict):
            raise ProviderError("AbuseIPDB: falta el objeto data.")
        confidence_raw = int(data.get("abuseConfidenceScore", 0) or 0)
        score = min(max(confidence_raw, 0), 100) / 100
        if score >= 0.75:
            classification = "malicious"
        elif score >= 0.25:
            classification = "suspicious"
        elif score > 0:
            classification = "benign"
        else:
            classification = "unknown"
        return self._verdict(
            ioc_type,
            value_norm,
            fetched_at,
            malicious=score >= 0.25,
            score=score,
            confidence=0.8,
            classification=classification,
            details={
                "abuse_confidence": confidence_raw,
                "is_tor": bool(data.get("isTor", False)),
                "usage_type": data.get("usageType"),
                "country": data.get("countryCode"),
                "total_reports": data.get("totalReports", 0),
            },
            tags=tuple(
                tag
                for tag in (data.get("usageType"), data.get("countryCode"))
                if isinstance(tag, str)
            ),
        )
