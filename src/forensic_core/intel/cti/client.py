"""Cliente CTI asíncrono con caché, rate limit y circuit breaker (F4-05/F4-07)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.intel.cti.cache import CtiCache
from forensic_core.intel.cti.circuit import CircuitBreaker
from forensic_core.intel.cti.models import (
    CtiEnrichment,
    EnrichmentStatus,
    ProviderVerdict,
)
from forensic_core.intel.cti.policy import CtiPolicy
from forensic_core.intel.cti.providers.base import BaseProvider
from forensic_core.intel.cti.rate_limit import RateLimiter
from forensic_core.intel.cti.transport import HttpTransport, TransportError

__all__ = ["CtiClient"]

Clock = Callable[[], datetime]
Sleeper = Callable[[float], Awaitable[None]]

_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


@dataclass(frozen=True, slots=True)
class _QueryOutcome:
    verdict: ProviderVerdict | None = None
    error: str | None = None


class CtiClient:
    """Orquesta proveedores sin bloquear la ingesta ni filtrar datos privados."""

    def __init__(
        self,
        *,
        providers: Sequence[BaseProvider],
        cache: CtiCache,
        transport: HttpTransport,
        policy: CtiPolicy | None = None,
        clock: Clock = lambda: datetime.now(UTC),
        sleep: Sleeper = asyncio.sleep,
        rate_limiters: Mapping[str, RateLimiter] | None = None,
        circuit_breakers: Mapping[str, CircuitBreaker] | None = None,
        failure_threshold: int = 3,
        recovery_timeout: float = 60.0,
    ) -> None:
        self._providers = tuple(providers)
        self._cache = cache
        self._transport = transport
        self._policy = policy or CtiPolicy()
        self._clock = clock
        self._sleep = sleep
        self._limiters = dict(rate_limiters or {})
        self._breakers = dict(circuit_breakers or {})
        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout

    @property
    def policy(self) -> CtiPolicy:
        return self._policy

    def providers_for(self, ioc_type: IoCType) -> tuple[BaseProvider, ...]:
        return tuple(
            provider
            for provider in self._providers
            if provider.enabled and provider.supports(ioc_type)
        )

    async def enrich(self, ioc: IoC, *, bypass_cache: bool = False) -> CtiEnrichment:
        """Enriquece un IoC; nunca lanza por fallos de red o proveedor."""

        now = self._now()
        verdicts: list[ProviderVerdict] = []
        cached_flags: list[bool] = []
        errors: list[str] = []
        used_stale = False
        used_offline = False

        for provider in self.providers_for(ioc.type):
            entry = (
                None if bypass_cache else self._cache.get(provider.name, ioc.type, ioc.value_norm)
            )
            if entry is not None and entry.is_fresh(now) and not self._policy.offline:
                verdicts.append(entry.verdict)
                cached_flags.append(True)
                continue

            if not self._policy.allows_network(ioc.type, ioc.value_norm):
                used_offline = True
                if entry is not None and self._usable_stale(now, entry.verdict, entry.expires_at):
                    verdicts.append(entry.verdict)
                    cached_flags.append(True)
                    used_stale = True
                elif ioc.type in {IoCType.IPV4, IoCType.IPV6}:
                    errors.append(f"{provider.name}: ip_no_global")
                continue

            outcome = await self._query(provider, ioc, now)
            if outcome.verdict is not None:
                verdicts.append(outcome.verdict)
                cached_flags.append(False)
                continue
            if outcome.error:
                errors.append(f"{provider.name}: {outcome.error}")
            if entry is not None and self._usable_stale(now, entry.verdict, entry.expires_at):
                verdicts.append(entry.verdict)
                cached_flags.append(True)
                used_stale = True

        if self._policy.offline:
            status = EnrichmentStatus.OFFLINE
        elif any(not flag for flag in cached_flags):
            status = EnrichmentStatus.FRESH
        elif used_stale:
            status = EnrichmentStatus.STALE
        elif used_offline:
            status = EnrichmentStatus.OFFLINE
        elif verdicts:
            status = EnrichmentStatus.FRESH
        else:
            status = EnrichmentStatus.UNAVAILABLE

        as_of = max((verdict.fetched_at for verdict in verdicts), default=None)
        return CtiEnrichment(
            ioc_type=ioc.type,
            value_norm=ioc.value_norm,
            status=status,
            verdicts=tuple(verdicts),
            as_of=as_of,
            cached=bool(verdicts) and all(cached_flags),
            errors=tuple(errors),
        )

    async def enrich_many(
        self, iocs: Iterable[IoC], *, concurrency: int = 4
    ) -> list[CtiEnrichment]:
        if concurrency < 1:
            raise ValueError("concurrency debe ser >= 1.")
        semaphore = asyncio.Semaphore(concurrency)

        async def _run(ioc: IoC) -> CtiEnrichment:
            async with semaphore:
                return await self.enrich(ioc)

        return await asyncio.gather(*(_run(ioc) for ioc in iocs))

    async def close(self) -> None:
        await self._transport.close()

    def purge_expired(self) -> int:
        return self._cache.purge_expired(self._now())

    # -- internals -------------------------------------------------------
    async def _query(self, provider: BaseProvider, ioc: IoC, now: datetime) -> _QueryOutcome:
        breaker = self._breaker_for(provider.name)
        if not breaker.allow():
            return _QueryOutcome(error="circuit_open")
        limiter = self._limiters.get(provider.name)
        if limiter is not None:
            await limiter.acquire()

        last_error = "unknown_error"
        for attempt in range(self._policy.max_retries + 1):
            try:
                request = provider.build_request(ioc.type, ioc.value_norm)
                response = await self._transport.send(request, timeout=self._policy.timeout)
                if response.status in _RETRYABLE_STATUS:
                    raise TransportError(f"HTTP {response.status}")
                if response.status >= 400:
                    breaker.record_failure()
                    return _QueryOutcome(error=f"http_{response.status}")
                verdict = provider.parse(ioc.type, ioc.value_norm, response, fetched_at=now)
            except (TransportError, ValueError, KeyError, TypeError) as exc:
                last_error = str(exc) or type(exc).__name__
                if attempt < self._policy.max_retries:
                    await self._sleep(self._policy.backoff_seconds * (2**attempt))
                    continue
                breaker.record_failure()
                return _QueryOutcome(error=last_error)

            breaker.record_success()
            self._cache.put(verdict, ttl=self._policy.cache_ttl)
            return _QueryOutcome(verdict=verdict)

        breaker.record_failure()
        return _QueryOutcome(error=last_error)

    def _breaker_for(self, provider: str) -> CircuitBreaker:
        breaker = self._breakers.get(provider)
        if breaker is None:
            breaker = CircuitBreaker(
                failure_threshold=self._failure_threshold,
                recovery_timeout=self._recovery_timeout,
            )
            self._breakers[provider] = breaker
        return breaker

    def _usable_stale(self, now: datetime, verdict: ProviderVerdict, expires_at: datetime) -> bool:
        age = now - verdict.fetched_at
        return self._policy.is_stale_usable(age)

    def _now(self) -> datetime:
        moment = self._clock()
        if moment.tzinfo is None:
            return moment.replace(tzinfo=UTC)
        return moment.astimezone(UTC)
