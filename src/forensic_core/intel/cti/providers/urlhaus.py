"""Proveedor URLhaus de abuse.ch (F4-06)."""

from __future__ import annotations

from datetime import datetime

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.providers.base import BaseProvider
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["UrlhausProvider"]


class UrlhausProvider(BaseProvider):
    name = "urlhaus"
    supported = frozenset({IoCType.URL, IoCType.DOMAIN, IoCType.IPV4, IoCType.IPV6})

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Auth-Key"] = self.api_key
        if ioc_type is IoCType.URL:
            return HttpRequest(
                method="POST",
                url="https://urlhaus-api.abuse.ch/v1/url/",
                headers=headers,
                form_body={"url": value_norm},
            )
        return HttpRequest(
            method="POST",
            url="https://urlhaus-api.abuse.ch/v1/host/",
            headers=headers,
            form_body={"host": value_norm},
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
        status = str(payload.get("query_status", "no_results"))
        if status != "ok":
            return self._verdict(
                ioc_type,
                value_norm,
                fetched_at,
                malicious=False,
                score=0.0,
                confidence=0.6,
                classification="unknown",
                details={"query_status": status},
            )

        if ioc_type is IoCType.URL:
            url_status = str(payload.get("url_status", "")).lower()
            threat = payload.get("threat")
            tags = tuple(str(tag) for tag in payload.get("tags") or ())
            online = url_status == "online"
        else:
            entries = payload.get("urls") or []
            online = any(
                str(entry.get("url_status", "")).lower() == "online"
                for entry in entries
                if isinstance(entry, dict)
            )
            threats = {
                str(entry.get("threat"))
                for entry in entries
                if isinstance(entry, dict) and entry.get("threat")
            }
            threat = sorted(threats)[0] if threats else None
            tags = ()

        score = 1.0 if online else 0.6
        return self._verdict(
            ioc_type,
            value_norm,
            fetched_at,
            malicious=True,
            score=score,
            confidence=0.85,
            classification="malicious",
            details={
                "query_status": status,
                "url_status": "online" if online else "offline",
                "threat": threat,
            },
            tags=tags,
        )
