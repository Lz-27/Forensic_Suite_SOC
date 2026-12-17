"""GeoIP/ASN offline con GeoLite2 (F4-04).

Diseño *offline-first*: el núcleo no descarga nada. Los lectores ``.mmdb`` se
abren solo si el analista los ha instalado; si faltan, ``lookup`` devuelve
``None`` y el pipeline continúa. La caché reutiliza la tabla ``geoip_cache``
del esquema núcleo para no repetir consultas al fichero.
"""

from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

__all__ = [
    "GeoIpCache",
    "GeoIpDatabase",
    "GeoIpRecord",
    "GeoIpResolver",
    "open_geoip_database",
]

Clock = Callable[[], datetime]


@dataclass(frozen=True, slots=True)
class GeoIpRecord:
    """Datos geográficos y de red de una IP, sin dependencia de ``geoip2``."""

    ip: str
    country: str | None = None
    country_name: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    asn: int | None = None
    asn_org: str | None = None
    network: str | None = None
    source: str = "mmdb"
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        try:
            normalized = str(ipaddress.ip_address(self.ip))
        except ValueError as exc:
            raise ValueError(f"IP inválida: {self.ip!r}") from exc
        if normalized != self.ip:
            object.__setattr__(self, "ip", normalized)
        if self.latitude is not None and not -90.0 <= self.latitude <= 90.0:
            raise ValueError("latitude debe estar en -90..90.")
        if self.longitude is not None and not -180.0 <= self.longitude <= 180.0:
            raise ValueError("longitude debe estar en -180..180.")
        if self.asn is not None and self.asn < 0:
            raise ValueError("asn no puede ser negativo.")

    @property
    def is_empty(self) -> bool:
        return (
            self.country is None and self.city is None and self.asn is None and self.asn_org is None
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "country": self.country,
            "country_name": self.country_name,
            "city": self.city,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "asn": self.asn,
            "asn_org": self.asn_org,
            "network": self.network,
            "source": self.source,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def to_scoring_signals(self) -> dict[str, Any]:
        """Señales de contexto que consume ``scoring.yaml``."""

        return {
            "asn": self.asn,
            "asn_org": self.asn_org,
            "country": self.country,
        }


class GeoIpDatabase:
    """Lectores GeoLite2 City/ASN inyectables y tolerantes a datos ausentes."""

    def __init__(self, *, city_reader: Any = None, asn_reader: Any = None) -> None:
        self._city_reader = city_reader
        self._asn_reader = asn_reader

    @property
    def available(self) -> bool:
        return self._city_reader is not None or self._asn_reader is not None

    @classmethod
    def open(
        cls, *, city_path: str | Path | None = None, asn_path: str | Path | None = None
    ) -> GeoIpDatabase:
        """Abre los ``.mmdb`` indicados; sin rutas el resolutor queda inactivo."""

        return cls(
            city_reader=_open_reader(city_path),
            asn_reader=_open_reader(asn_path),
        )

    def lookup(self, value: str, *, allow_private: bool = False) -> GeoIpRecord | None:
        """Devuelve datos de la IP o ``None`` si no hay base o no hay registro."""

        address = ipaddress.ip_address(value)
        if not address.is_global and not allow_private:
            return None
        if not self.available:
            return None

        normalized = str(address)
        country = country_name = city = latitude = longitude = network = None
        if self._city_reader is not None:
            try:
                response = self._city_reader.city(normalized)
            except Exception:  # geoip2.AddressNotFoundError y respuestas corruptas
                response = None
            if response is not None:
                country = _attr(response, "country", "iso_code")
                country_name = _attr(response, "country", "name")
                city = _attr(response, "city", "name")
                latitude = _attr(response, "location", "latitude")
                longitude = _attr(response, "location", "longitude")
                network = _attr(response, "traits", "network")
                if network is not None:
                    network = str(network)

        asn = asn_org = None
        if self._asn_reader is not None:
            try:
                response = self._asn_reader.asn(normalized)
            except Exception:
                response = None
            if response is not None:
                asn_value = _attr(response, "autonomous_system_number")
                asn = int(asn_value) if asn_value is not None else None
                asn_org = _attr(response, "autonomous_system_organization")
                asn_network = _attr(response, "network")
                if asn_network is not None:
                    network = str(asn_network)

        record = GeoIpRecord(
            ip=normalized,
            country=country,
            country_name=country_name,
            city=city,
            latitude=float(latitude) if latitude is not None else None,
            longitude=float(longitude) if longitude is not None else None,
            asn=asn,
            asn_org=asn_org,
            network=network,
            source="mmdb",
        )
        return None if record.is_empty else record

    def close(self) -> None:
        for reader in (self._city_reader, self._asn_reader):
            close = getattr(reader, "close", None)
            if callable(close):
                close()
        self._city_reader = None
        self._asn_reader = None


class GeoIpCache:
    """Caché local sobre la tabla ``geoip_cache`` del esquema núcleo."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._conn = connection

    def get(
        self,
        value: str,
        *,
        max_age: timedelta | None = None,
        now: datetime | None = None,
    ) -> GeoIpRecord | None:
        normalized = str(ipaddress.ip_address(value))
        row = self._conn.execute(
            "SELECT country, city, asn, org, latitude, longitude, updated_at "
            "FROM geoip_cache WHERE ip = ?",
            (normalized,),
        ).fetchone()
        if row is None:
            return None
        updated_at = _parse_datetime(row[6])
        if max_age is not None:
            moment = _ensure_utc(now or datetime.now(UTC))
            if updated_at is None or moment - updated_at > max_age:
                return None
        record = GeoIpRecord(
            ip=normalized,
            country=row[0],
            city=row[1],
            asn=int(row[2]) if row[2] is not None else None,
            asn_org=row[3],
            latitude=float(row[4]) if row[4] is not None else None,
            longitude=float(row[5]) if row[5] is not None else None,
            source="cache",
            updated_at=updated_at,
        )
        return None if record.is_empty else record

    def put(self, record: GeoIpRecord, *, now: datetime | None = None) -> datetime:
        moment = _ensure_utc(record.updated_at or now or datetime.now(UTC))
        self._conn.execute(
            """
            INSERT INTO geoip_cache
                (ip, country, city, asn, org, latitude, longitude, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                country = excluded.country,
                city = excluded.city,
                asn = excluded.asn,
                org = excluded.org,
                latitude = excluded.latitude,
                longitude = excluded.longitude,
                updated_at = excluded.updated_at
            """,
            (
                record.ip,
                record.country,
                record.city,
                record.asn,
                record.asn_org,
                record.latitude,
                record.longitude,
                moment.isoformat(),
            ),
        )
        return moment

    def delete(self, value: str) -> bool:
        normalized = str(ipaddress.ip_address(value))
        cursor = self._conn.execute("DELETE FROM geoip_cache WHERE ip = ?", (normalized,))
        return cursor.rowcount > 0

    def purge(self, *, older_than: timedelta, now: datetime | None = None) -> int:
        if older_than < timedelta(0):
            raise ValueError("older_than no puede ser negativo.")
        moment = _ensure_utc(now or datetime.now(UTC))
        cursor = self._conn.execute(
            "DELETE FROM geoip_cache WHERE updated_at <= ?",
            ((moment - older_than).isoformat(),),
        )
        return int(cursor.rowcount)

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM geoip_cache").fetchone()
        return int(row[0]) if row is not None else 0


class GeoIpResolver:
    """Combina base offline y caché; nunca lanza por una IP sin datos."""

    def __init__(
        self,
        database: GeoIpDatabase | None,
        cache: GeoIpCache | None = None,
        *,
        max_age: timedelta = timedelta(days=30),
        allow_private: bool = False,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        if max_age < timedelta(0):
            raise ValueError("max_age no puede ser negativo.")
        self._database = database
        self._cache = cache
        self._max_age = max_age
        self._allow_private = allow_private
        self._clock = clock

    @classmethod
    def from_paths(
        cls,
        *,
        city_path: str | Path | None = None,
        asn_path: str | Path | None = None,
        cache: GeoIpCache | None = None,
        max_age: timedelta = timedelta(days=30),
        allow_private: bool = False,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> GeoIpResolver:
        return cls(
            GeoIpDatabase.open(city_path=city_path, asn_path=asn_path),
            cache,
            max_age=max_age,
            allow_private=allow_private,
            clock=clock,
        )

    @property
    def available(self) -> bool:
        return self._database is not None and self._database.available

    def resolve(self, value: str, *, refresh: bool = False) -> GeoIpRecord | None:
        """Devuelve el registro más reciente disponible para ``value``."""

        address = ipaddress.ip_address(value)
        if not address.is_global and not self._allow_private:
            return None
        normalized = str(address)
        now = _ensure_utc(self._clock())

        if self._cache is not None and not refresh:
            cached = self._cache.get(normalized, max_age=self._max_age, now=now)
            if cached is not None:
                return cached

        if self._database is None:
            return None
        record = self._database.lookup(normalized, allow_private=self._allow_private)
        if record is None:
            return None
        record = replace(record, updated_at=now)
        if self._cache is not None:
            self._cache.put(record, now=now)
        return record

    def resolve_many(
        self, values: Iterable[str], *, refresh: bool = False
    ) -> dict[str, GeoIpRecord]:
        result: dict[str, GeoIpRecord] = {}
        for value in values:
            try:
                record = self.resolve(value, refresh=refresh)
            except ValueError:
                continue
            if record is not None:
                result[record.ip] = record
        return result

    def close(self) -> None:
        if self._database is not None:
            self._database.close()


def open_geoip_database(
    *, city_path: str | Path | None = None, asn_path: str | Path | None = None
) -> GeoIpDatabase:
    """Atajo compatible con composition roots y scripts."""

    return GeoIpDatabase.open(city_path=city_path, asn_path=asn_path)


def _open_reader(path: str | Path | None) -> Any:
    if path is None:
        return None
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"No existe la base GeoIP: {source}")
    try:
        import geoip2.database
    except ImportError as exc:  # pragma: no cover - extra opcional
        raise RuntimeError(
            "geoip2 no está instalado; use el extra 'intel' o mantenga GeoIP desactivado."
        ) from exc
    return geoip2.database.Reader(str(source))


def _attr(payload: Any, *path: str) -> Any:
    current = payload
    for key in path:
        if current is None:
            return None
        current = getattr(current, key, None)
    return current


def _parse_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    try:
        return _ensure_utc(datetime.fromisoformat(str(value)))
    except ValueError:
        return None


def _ensure_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)
