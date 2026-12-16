"""F4-04: caché GeoIP y resolutor offline sobre SQLite."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from forensic_core.intel.geoip import (
    GeoIpCache,
    GeoIpDatabase,
    GeoIpRecord,
    GeoIpResolver,
)
from forensic_core.storage.connection import Database

pytestmark = pytest.mark.integration

NOW = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)


@dataclass
class _Named:
    name: str | None = None
    iso_code: str | None = None


@dataclass
class _Location:
    latitude: float | None = None
    longitude: float | None = None


@dataclass
class _Traits:
    network: object = None


@dataclass
class _CityResponse:
    country: _Named
    city: _Named
    location: _Location
    traits: _Traits


class _CityReader:
    def __init__(self, response: _CityResponse | None) -> None:
        self._response = response
        self.calls = 0

    def city(self, value: str) -> _CityResponse:
        self.calls += 1
        if self._response is None:
            raise LookupError(value)
        return self._response


def _reader() -> _CityReader:
    return _CityReader(
        _CityResponse(
            country=_Named(name="Netherlands", iso_code="NL"),
            city=_Named(name="Amsterdam"),
            location=_Location(latitude=52.37, longitude=4.9),
            traits=_Traits(),
        )
    )


def _record(value: str = "8.8.8.8", **kwargs: Any) -> GeoIpRecord:
    return GeoIpRecord(
        ip=value,
        country="US",
        city="Mountain View",
        latitude=37.4,
        longitude=-122.1,
        asn=15169,
        asn_org="GOOGLE",
        **kwargs,
    )


def test_cache_roundtrip_and_delete(core_database: Database) -> None:
    with core_database.transaction() as conn:
        cache = GeoIpCache(conn)

        assert cache.put(_record(), now=NOW) == NOW
        loaded = cache.get("8.8.8.8", now=NOW)

        assert loaded is not None
        assert loaded.country == "US"
        assert loaded.asn == 15169
        assert loaded.asn_org == "GOOGLE"
        assert loaded.source == "cache"
        assert loaded.updated_at == NOW
        assert cache.count() == 1
        assert cache.delete("8.8.8.8") is True
        assert cache.get("8.8.8.8") is None
        assert cache.count() == 0


def test_cache_respects_max_age_and_purges(core_database: Database) -> None:
    with core_database.transaction() as conn:
        cache = GeoIpCache(conn)
        cache.put(_record("8.8.8.8"), now=NOW - timedelta(days=40))
        cache.put(_record("1.1.1.1"), now=NOW)

        assert cache.get("8.8.8.8", max_age=timedelta(days=30), now=NOW) is None
        assert cache.get("1.1.1.1", max_age=timedelta(days=30), now=NOW) is not None
        assert cache.purge(older_than=timedelta(days=30), now=NOW) == 1
        assert cache.count() == 1


def test_cache_rejects_invalid_values(core_database: Database) -> None:
    with core_database.transaction() as conn:
        cache = GeoIpCache(conn)

        with pytest.raises(ValueError):
            cache.get("no-es-ip")
        with pytest.raises(ValueError):
            cache.purge(older_than=timedelta(days=-1))


def test_resolver_uses_database_then_cache(core_database: Database) -> None:
    reader = _reader()
    database = GeoIpDatabase(city_reader=reader)
    with core_database.transaction() as conn:
        cache = GeoIpCache(conn)
        resolver = GeoIpResolver(database, cache, clock=lambda: NOW)

        first = resolver.resolve("8.8.8.8")
        second = resolver.resolve("8.8.8.8")

        assert first is not None and first.source == "mmdb"
        assert second is not None and second.source == "cache"
        assert first.updated_at == NOW
        assert reader.calls == 1
        assert cache.count() == 1


def test_resolver_refresh_bypasses_cache(core_database: Database) -> None:
    reader = _reader()
    with core_database.transaction() as conn:
        cache = GeoIpCache(conn)
        resolver = GeoIpResolver(GeoIpDatabase(city_reader=reader), cache, clock=lambda: NOW)

        resolver.resolve("8.8.8.8")
        refreshed = resolver.resolve("8.8.8.8", refresh=True)

        assert refreshed is not None
        assert reader.calls == 2


def test_resolver_returns_none_without_data(core_database: Database) -> None:
    with core_database.transaction() as conn:
        resolver = GeoIpResolver(
            GeoIpDatabase(city_reader=_CityReader(None)),
            GeoIpCache(conn),
            clock=lambda: NOW,
        )

        assert resolver.resolve("8.8.8.8") is None
        assert resolver.resolve("10.0.0.5") is None
        assert resolver.resolve_many(["8.8.8.8", "no-es-ip"]) == {}


def test_resolver_from_paths_without_databases(core_database: Database) -> None:
    with core_database.transaction() as conn:
        resolver = GeoIpResolver.from_paths(cache=GeoIpCache(conn))

        assert resolver.available is False
        assert resolver.resolve("8.8.8.8") is None


def test_resolver_validates_max_age() -> None:
    with pytest.raises(ValueError):
        GeoIpResolver(None, max_age=timedelta(days=-1))
