"""F4-06: construcción de peticiones y parseo de proveedores CTI."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import pytest
from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.providers import (
    PROVIDER_CLASSES,
    AbuseIPDBProvider,
    GreyNoiseProvider,
    OtxProvider,
    ShodanProvider,
    UrlhausProvider,
    VirusTotalProvider,
    build_providers,
    provider_names,
)
from forensic_core.intel.cti.providers.base import classify_score
from forensic_core.intel.cti.transport import HttpResponse

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)


def _response(payload: object, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(payload).encode("utf-8"))


def test_provider_registry_and_factory() -> None:
    assert provider_names() == (
        "virustotal",
        "abuseipdb",
        "shodan",
        "greynoise",
        "otx",
        "urlhaus",
    )
    providers = build_providers({"virustotal": "key"})
    by_name = {provider.name: provider for provider in providers}

    assert by_name["virustotal"].enabled is True
    assert by_name["abuseipdb"].enabled is False
    assert by_name["greynoise"].enabled is True
    assert set(PROVIDER_CLASSES) == set(provider_names())


def test_virustotal_parses_stats_and_builds_requests() -> None:
    provider = VirusTotalProvider("api-key")
    payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 3,
                    "suspicious": 1,
                    "harmless": 6,
                    "undetected": 0,
                }
            }
        }
    }

    verdict = provider.parse(IoCType.IPV4, "8.8.8.8", _response(payload), fetched_at=NOW)
    request = provider.build_request(IoCType.URL, "https://evil.example.com/a")

    assert verdict.provider == "virustotal"
    assert verdict.malicious is True
    assert verdict.score == pytest.approx(0.35)
    assert verdict.classification == "suspicious"
    assert verdict.details["malicious"] == 3
    assert request.headers["x-apikey"] == "api-key"
    assert base64.urlsafe_b64encode(b"https://evil.example.com/a").decode().rstrip("=") in (
        request.url
    )


def test_abuseipdb_parses_confidence() -> None:
    provider = AbuseIPDBProvider("key")
    payload = {
        "data": {
            "abuseConfidenceScore": 90,
            "isTor": True,
            "usageType": "Data Center",
            "countryCode": "NL",
            "totalReports": 12,
        }
    }

    verdict = provider.parse(IoCType.IPV4, "8.8.8.8", _response(payload), fetched_at=NOW)

    assert verdict.malicious is True
    assert verdict.score == pytest.approx(0.9)
    assert verdict.classification == "malicious"
    assert verdict.details["is_tor"] is True
    assert "Data Center" in verdict.tags


def test_shodan_parses_vulnerabilities() -> None:
    provider = ShodanProvider("key")
    payload = {
        "ports": [22, 443],
        "vulns": {"CVE-2024-0001": {}, "CVE-2024-0002": {}},
        "tags": ["vpn"],
        "os": "Linux",
    }

    verdict = provider.parse(IoCType.IPV4, "8.8.8.8", _response(payload), fetched_at=NOW)

    assert verdict.malicious is True
    assert verdict.score == pytest.approx(2 / 3)
    assert verdict.details["ports"] == [22, 443]
    assert verdict.details["vulns"] == ["CVE-2024-0001", "CVE-2024-0002"]


def test_greynoise_maps_classification() -> None:
    provider = GreyNoiseProvider()
    payload = {
        "classification": "malicious",
        "noise": True,
        "riot": False,
        "name": "scanner",
        "last_seen": "2026-01-10",
    }

    verdict = provider.parse(IoCType.IPV4, "8.8.8.8", _response(payload), fetched_at=NOW)

    assert provider.enabled is True
    assert verdict.malicious is True
    assert verdict.score == 1.0
    assert verdict.details["noise"] is True


def test_otx_uses_pulse_count() -> None:
    provider = OtxProvider("key")
    payload = {"pulse_info": {"count": 6}}

    verdict = provider.parse(IoCType.DOMAIN, "evil.example.com", _response(payload), fetched_at=NOW)

    assert verdict.malicious is True
    assert verdict.score == pytest.approx(0.6)
    assert verdict.classification == "malicious"
    assert verdict.details["pulse_count"] == 6


def test_urlhaus_online_and_no_results() -> None:
    provider = UrlhausProvider("key")
    online_payload = {
        "query_status": "ok",
        "url_status": "online",
        "threat": "malware_download",
        "tags": ["emotet"],
    }

    online = provider.parse(
        IoCType.URL,
        "http://evil.example.com/x",
        _response(online_payload),
        fetched_at=NOW,
    )
    empty = provider.parse(
        IoCType.DOMAIN,
        "evil.example.com",
        _response({"query_status": "no_results"}),
        fetched_at=NOW,
    )

    assert online.malicious is True
    assert online.score == 1.0
    assert online.details["threat"] == "malware_download"
    assert empty.malicious is False
    assert empty.score == 0.0
    assert empty.classification == "unknown"


def test_urlhaus_host_payload_aggregates_entries() -> None:
    provider = UrlhausProvider("key")
    payload = {
        "query_status": "ok",
        "urls": [
            {"url_status": "offline", "threat": "malware_download"},
            {"url_status": "online", "threat": "malware_download"},
        ],
    }

    verdict = provider.parse(IoCType.DOMAIN, "evil.example.com", _response(payload), fetched_at=NOW)

    assert verdict.malicious is True
    assert verdict.details["url_status"] == "online"
    assert verdict.details["threat"] == "malware_download"


def test_classify_score_thresholds() -> None:
    assert classify_score(0.9) == "malicious"
    assert classify_score(0.5) == "suspicious"
    assert classify_score(0.1) == "benign"
    assert classify_score(0.0) == "unknown"
