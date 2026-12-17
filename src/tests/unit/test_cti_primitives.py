"""F4-05/F4-07: primitivas de rate limit, circuit breaker y política."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.circuit import CircuitBreaker
from forensic_core.intel.cti.models import CtiEnrichment, EnrichmentStatus, ProviderVerdict
from forensic_core.intel.cti.policy import CtiPolicy
from forensic_core.intel.cti.rate_limit import RateLimiter

pytestmark = pytest.mark.unit

NOW = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)


def test_rate_limiter_spaces_requests() -> None:
    now = [0.0]
    slept: list[float] = []

    def clock() -> float:
        return now[0]

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    async def run() -> None:
        limiter = RateLimiter(1.0, clock=clock, sleep=sleep)
        await limiter.acquire()
        await limiter.acquire()
        await limiter.acquire()

    asyncio.run(run())

    assert slept == [1.0, 1.0]


def test_rate_limiter_validation() -> None:
    with pytest.raises(ValueError):
        RateLimiter(-1)


def test_circuit_breaker_opens_and_recovers() -> None:
    now = [0.0]
    breaker = CircuitBreaker(failure_threshold=2, recovery_timeout=10.0, clock=lambda: now[0])

    assert breaker.allow() is True
    breaker.record_failure()
    assert breaker.allow() is True
    breaker.record_failure()
    assert breaker.allow() is False

    now[0] = 11.0
    assert breaker.allow() is True
    breaker.record_success()
    assert breaker.failures == 0


def test_policy_blocks_private_and_non_global_ips() -> None:
    policy = CtiPolicy()

    assert policy.allows_network(IoCType.IPV4, "8.8.8.8") is True
    assert policy.allows_network(IoCType.IPV4, "10.0.0.5") is False
    assert policy.allows_network(IoCType.IPV6, "fd00::1") is False
    assert policy.allows_network(IoCType.IPV4, "203.0.113.9") is False
    assert policy.allows_network(IoCType.DOMAIN, "evil.example.com") is True
    assert CtiPolicy(offline=True).allows_network(IoCType.IPV4, "8.8.8.8") is False


def test_policy_can_explicitly_allow_private() -> None:
    policy = CtiPolicy(allow_private=True)

    assert policy.allows_network(IoCType.IPV4, "10.0.0.5") is True


def test_policy_validation() -> None:
    with pytest.raises(ValueError):
        CtiPolicy(cache_ttl=timedelta(0))
    with pytest.raises(ValueError):
        CtiPolicy(timeout=0)
    with pytest.raises(ValueError):
        CtiPolicy(max_retries=-1)


def test_verdict_roundtrip_and_validation() -> None:
    verdict = ProviderVerdict(
        provider="virustotal",
        ioc_type=IoCType.DOMAIN,
        value_norm="evil.example.com",
        fetched_at=NOW,
        malicious=True,
        score=0.8,
        confidence=0.9,
        classification="malicious",
        tags=("phishing",),
        details={"malicious": 8},
    )

    restored = ProviderVerdict.from_dict(verdict.to_dict())

    assert restored == verdict
    with pytest.raises(ValueError):
        ProviderVerdict(
            provider="x",
            ioc_type=IoCType.IPV4,
            value_norm="8.8.8.8",
            fetched_at=NOW,
            score=2.0,
        )


def test_enrichment_aggregates_signals() -> None:
    verdicts = (
        ProviderVerdict(
            provider="virustotal",
            ioc_type=IoCType.IPV4,
            value_norm="8.8.8.8",
            fetched_at=NOW,
            malicious=True,
            classification="malicious",
            details={"malicious": 7},
        ),
        ProviderVerdict(
            provider="abuseipdb",
            ioc_type=IoCType.IPV4,
            value_norm="8.8.8.8",
            fetched_at=NOW,
            classification="suspicious",
            details={"abuse_confidence": 50, "is_tor": True},
        ),
        ProviderVerdict(
            provider="greynoise",
            ioc_type=IoCType.IPV4,
            value_norm="8.8.8.8",
            fetched_at=NOW,
            classification="benign",
        ),
    )
    enrichment = CtiEnrichment(
        ioc_type=IoCType.IPV4,
        value_norm="8.8.8.8",
        status=EnrichmentStatus.FRESH,
        verdicts=verdicts,
        as_of=NOW,
    )

    assert enrichment.malicious is True
    assert enrichment.classification == "malicious"
    assert enrichment.scoring_signals() == {
        "vt_positives": 7,
        "abuse_confidence": 50,
        "is_tor": True,
        "greynoise_classification": "benign",
    }
    assert enrichment.to_dict()["status"] == "fresh"
