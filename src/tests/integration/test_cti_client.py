"""F4-05/F4-07: cliente CTI con transporte simulado, caché y política."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.intel.cti.cache import CtiCache
from forensic_core.intel.cti.client import CtiClient
from forensic_core.intel.cti.models import EnrichmentStatus, ProviderVerdict
from forensic_core.intel.cti.policy import CtiPolicy
from forensic_core.intel.cti.providers.base import BaseProvider
from forensic_core.intel.cti.transport import (
    HttpRequest,
    HttpResponse,
    TransportError,
)
from forensic_core.storage.connection import Database

pytestmark = pytest.mark.integration

NOW = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)


class StubProvider(BaseProvider):
    name = "stub"
    supported = frozenset({IoCType.IPV4})
    requires_key = False

    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        return HttpRequest(method="GET", url=f"https://stub.test/{value_norm}")

    def parse(
        self,
        ioc_type: IoCType,
        value_norm: str,
        response: HttpResponse,
        *,
        fetched_at: datetime,
    ) -> ProviderVerdict:
        return ProviderVerdict(
            provider=self.name,
            ioc_type=ioc_type,
            value_norm=value_norm,
            fetched_at=fetched_at,
            malicious=True,
            score=0.8,
            confidence=0.8,
            classification="suspicious",
            details={"malicious": 4},
        )


class FakeTransport:
    def __init__(self, responses: list[HttpResponse | Exception] | None = None) -> None:
        self._responses = list(responses or [])
        self.calls: list[HttpRequest] = []
        self.closed = False

    async def send(self, request: HttpRequest, *, timeout: float) -> HttpResponse:
        self.calls.append(request)
        if not self._responses:
            raise TransportError("sin respuestas simuladas")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    async def close(self) -> None:
        self.closed = True


def _ioc(value: str = "8.8.8.8") -> IoC:
    return IoC(
        case_id=1,
        type=IoCType.IPV4,
        value=value,
        value_norm=value,
        first_seen=NOW,
        last_seen=NOW,
    )


def _verdict(value: str = "8.8.8.8", *, fetched_at: datetime = NOW) -> ProviderVerdict:
    return ProviderVerdict(
        provider="stub",
        ioc_type=IoCType.IPV4,
        value_norm=value,
        fetched_at=fetched_at,
        malicious=True,
        score=0.8,
        confidence=0.8,
        classification="suspicious",
    )


def _client(
    cache: CtiCache,
    transport: FakeTransport,
    *,
    policy: CtiPolicy | None = None,
    failure_threshold: int = 3,
) -> CtiClient:
    return CtiClient(
        providers=[StubProvider()],
        cache=cache,
        transport=transport,
        policy=policy or CtiPolicy(),
        clock=lambda: NOW,
        sleep=_no_sleep,
        failure_threshold=failure_threshold,
    )


async def _no_sleep(_seconds: float) -> None:
    return None


def _ok() -> HttpResponse:
    return HttpResponse(status=200, body=b"{}")


def test_fresh_cache_avoids_network(core_database: Database) -> None:
    transport = FakeTransport()
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        cache.put(_verdict(), ttl=timedelta(hours=2))

        result = asyncio.run(_client(cache, transport).enrich(_ioc()))

    assert result.status is EnrichmentStatus.FRESH
    assert result.cached is True
    assert result.malicious is True
    assert transport.calls == []


def test_network_success_is_cached(core_database: Database) -> None:
    transport = FakeTransport([_ok()])
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        result = asyncio.run(_client(cache, transport).enrich(_ioc()))
        stored = cache.get("stub", IoCType.IPV4, "8.8.8.8")

    assert result.status is EnrichmentStatus.FRESH
    assert result.cached is False
    assert stored is not None
    assert stored.verdict.score == 0.8
    assert len(transport.calls) == 1
    assert transport.calls[0].url == "https://stub.test/8.8.8.8"


def test_expired_cache_falls_back_to_stale(core_database: Database) -> None:
    transport = FakeTransport([TransportError("caido")])
    old = NOW - timedelta(days=3)
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        cache.put(_verdict(fetched_at=old), ttl=timedelta(days=1))

        result = asyncio.run(_client(cache, transport).enrich(_ioc()))

    assert result.status is EnrichmentStatus.STALE
    assert result.cached is True
    assert result.as_of == old


def test_offline_mode_uses_cache_without_network(core_database: Database) -> None:
    transport = FakeTransport([TransportError("no debe llamarse")])
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        cache.put(_verdict(), ttl=timedelta(hours=1))

        result = asyncio.run(
            _client(cache, transport, policy=CtiPolicy(offline=True)).enrich(_ioc())
        )

    assert result.status is EnrichmentStatus.OFFLINE
    assert result.verdicts
    assert transport.calls == []


def test_private_ip_is_never_sent(core_database: Database) -> None:
    transport = FakeTransport([_ok()])
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        result = asyncio.run(_client(cache, transport).enrich(_ioc("10.0.0.5")))

    assert result.status is EnrichmentStatus.OFFLINE
    assert result.verdicts == ()
    assert transport.calls == []
    assert any("ip_no_global" in error for error in result.errors)


def test_retries_transient_errors(core_database: Database) -> None:
    transport = FakeTransport([HttpResponse(status=500), HttpResponse(status=429), _ok()])
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        client = CtiClient(
            providers=[StubProvider()],
            cache=cache,
            transport=transport,
            policy=CtiPolicy(max_retries=2, backoff_seconds=0),
            clock=lambda: NOW,
            sleep=_no_sleep,
        )
        result = asyncio.run(client.enrich(_ioc()))

    assert result.status is EnrichmentStatus.FRESH
    assert len(transport.calls) == 3


def test_circuit_breaker_stops_calling_provider(core_database: Database) -> None:
    transport = FakeTransport([HttpResponse(status=500)] * 4)
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        client = _client(
            cache,
            transport,
            policy=CtiPolicy(max_retries=0),
            failure_threshold=2,
        )
        first = asyncio.run(client.enrich(_ioc()))
        second = asyncio.run(client.enrich(_ioc()))
        third = asyncio.run(client.enrich(_ioc()))

    assert first.status is EnrichmentStatus.UNAVAILABLE
    assert second.status is EnrichmentStatus.UNAVAILABLE
    assert third.status is EnrichmentStatus.UNAVAILABLE
    assert any("circuit_open" in error for error in third.errors)
    assert len(transport.calls) == 2


def test_bypass_cache_forces_network(core_database: Database) -> None:
    transport = FakeTransport([_ok()])
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        cache.put(_verdict(), ttl=timedelta(hours=2))

        result = asyncio.run(_client(cache, transport).enrich(_ioc(), bypass_cache=True))

    assert result.status is EnrichmentStatus.FRESH
    assert result.cached is False
    assert len(transport.calls) == 1


def test_enrich_many_preserves_order(core_database: Database) -> None:
    transport = FakeTransport([_ok(), _ok()])
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        results = asyncio.run(
            _client(cache, transport).enrich_many([_ioc("8.8.8.8"), _ioc("1.1.1.1")])
        )

    assert [result.value_norm for result in results] == ["8.8.8.8", "1.1.1.1"]


def test_purge_expired_cache(core_database: Database) -> None:
    with core_database.transaction() as conn:
        cache = CtiCache(conn)
        cache.put(_verdict(fetched_at=NOW - timedelta(days=4)), ttl=timedelta(days=1))
        cache.put(_verdict(value="1.1.1.1"), ttl=timedelta(days=1))

        removed = cache.purge_expired(NOW)

        assert removed == 1
        assert cache.count() == 1
