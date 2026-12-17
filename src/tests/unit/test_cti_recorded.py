"""F4-10: respuestas HTTP grabadas de los proveedores CTI."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import CtiEnrichment, EnrichmentStatus
from forensic_core.intel.cti.providers import (
    AbuseIPDBProvider,
    GreyNoiseProvider,
    OtxProvider,
    ShodanProvider,
    UrlhausProvider,
    VirusTotalProvider,
)
from forensic_core.intel.cti.providers.base import BaseProvider
from forensic_core.intel.cti.transport import HttpResponse
from forensic_core.intel.scoring import RiskScorer

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "cti"


def _response(name: str) -> HttpResponse:
    payload = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return HttpResponse(status=200, body=json.dumps(payload).encode("utf-8"))


def _parse(provider: BaseProvider, ioc_type: IoCType, value: str, fixture: str) -> Any:
    return provider.parse(ioc_type, value, _response(fixture), fetched_at=NOW)


def test_virustotal_recorded_response() -> None:
    verdict = _parse(VirusTotalProvider("key"), IoCType.IPV4, "8.8.8.8", "virustotal_ip.json")

    assert verdict.malicious is True
    assert verdict.details["malicious"] == 6
    assert verdict.score == pytest.approx(7 / 80)
    assert verdict.classification == "benign"


def test_abuseipdb_recorded_response() -> None:
    verdict = _parse(AbuseIPDBProvider("key"), IoCType.IPV4, "8.8.8.8", "abuseipdb_ip.json")

    assert verdict.malicious is True
    assert verdict.score == 1.0
    assert verdict.details["abuse_confidence"] == 100
    assert verdict.details["is_tor"] is False
    assert "US" in verdict.tags


def test_greynoise_recorded_response() -> None:
    verdict = _parse(GreyNoiseProvider(), IoCType.IPV4, "8.8.8.8", "greynoise_ip.json")

    assert verdict.classification == "benign"
    assert verdict.score == 0.0
    assert verdict.details["riot"] is True


def test_shodan_recorded_response() -> None:
    verdict = _parse(ShodanProvider("key"), IoCType.IPV4, "203.0.113.9", "shodan_ip.json")

    assert verdict.malicious is True
    assert verdict.score == pytest.approx(2 / 3)
    assert verdict.details["vulns"] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert verdict.details["ports"] == [22, 80, 443]


def test_otx_recorded_response() -> None:
    verdict = _parse(OtxProvider("key"), IoCType.DOMAIN, "evil.example.com", "otx_domain.json")

    assert verdict.malicious is True
    assert verdict.score == pytest.approx(0.6)
    assert verdict.details["pulse_count"] == 6


def test_urlhaus_recorded_response() -> None:
    verdict = _parse(
        UrlhausProvider("key"),
        IoCType.URL,
        "http://evil.example.com/payload.bin",
        "urlhaus_url.json",
    )

    assert verdict.malicious is True
    assert verdict.score == 1.0
    assert verdict.details["threat"] == "malware_download"
    assert "emotet" in verdict.tags


def test_recorded_verdicts_drive_deterministic_scoring() -> None:
    verdicts = (
        _parse(VirusTotalProvider("key"), IoCType.IPV4, "8.8.8.8", "virustotal_ip.json"),
        _parse(AbuseIPDBProvider("key"), IoCType.IPV4, "8.8.8.8", "abuseipdb_ip.json"),
        _parse(GreyNoiseProvider(), IoCType.IPV4, "8.8.8.8", "greynoise_ip.json"),
    )
    enrichment = CtiEnrichment(
        ioc_type=IoCType.IPV4,
        value_norm="8.8.8.8",
        status=EnrichmentStatus.FRESH,
        verdicts=verdicts,
        as_of=NOW,
    )

    first = RiskScorer().score(enrichment.scoring_signals())
    second = RiskScorer().score(enrichment.scoring_signals())

    assert enrichment.malicious is True
    assert first.score == 25
    assert first.confidence == pytest.approx(0.4)
    assert first.to_dict() == second.to_dict()
