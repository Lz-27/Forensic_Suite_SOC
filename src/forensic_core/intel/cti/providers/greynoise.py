"""Proveedor GreyNoise (F4-06)."""

from __future__ import annotations

from datetime import datetime

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.providers.base import BaseProvider
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["GreyNoiseProvider"]

_SCORES = {"malicious": 1.0, "unknown": 0.3, "benign": 0.0}


class GreyNoiseProvider(BaseProvider):
    name = "greynoise"
    supported = frozenset({IoCType.IPV4, IoCType.IPV6})
    requires_key = False

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["key"] = self.api_key
        return HttpRequest(
            method="GET",
            url=f"https://api.greynoise.io/v3/community/{value_norm}",
            headers=headers,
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
        classification = str(payload.get("classification", "unknown")).lower()
        score = _SCORES.get(classification, 0.3)
        return self._verdict(
            ioc_type,
            value_norm,
            fetched_at,
            malicious=classification == "malicious",
            score=score,
            confidence=0.8,
            classification=classification,
            details={
                "noise": bool(payload.get("noise", False)),
                "riot": bool(payload.get("riot", False)),
                "name": payload.get("name"),
                "last_seen": payload.get("last_seen"),
            },
            tags=(classification,),
        )
