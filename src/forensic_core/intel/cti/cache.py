"""Caché TTL de respuestas CTI sobre SQLite (F4-05).

Reutiliza la tabla ``cti_cache`` del esquema núcleo: ``kind`` almacena el tipo
de indicador, ``indicator`` el valor normalizado y ``payload_json`` el
veredicto completo.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import CacheEntry, ProviderVerdict

__all__ = ["CtiCache"]

_SELECT_SQL = """
    SELECT payload_json, fetched_at, expires_at
    FROM cti_cache
    WHERE provider = ? AND indicator = ? AND kind = ?
"""
_UPSERT_SQL = """
    INSERT INTO cti_cache
        (provider, indicator, kind, fetched_at, expires_at, status, http_status, payload_json)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(provider, indicator, kind) DO UPDATE SET
        fetched_at = excluded.fetched_at,
        expires_at = excluded.expires_at,
        status = excluded.status,
        http_status = excluded.http_status,
        payload_json = excluded.payload_json
"""
_DELETE_SQL = "DELETE FROM cti_cache WHERE provider = ? AND indicator = ? AND kind = ?"
_PURGE_SQL = "DELETE FROM cti_cache WHERE expires_at <= ?"
_COUNT_SQL = "SELECT COUNT(*) FROM cti_cache"


class CtiCache:
    """Persistencia local de veredictos con expiración explícita."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._conn = connection

    def get(self, provider: str, ioc_type: IoCType, value_norm: str) -> CacheEntry | None:
        row = self._conn.execute(_SELECT_SQL, (provider, value_norm, str(ioc_type))).fetchone()
        if row is None:
            return None
        payload_json, expires_at = row[0], row[2]
        try:
            verdict = ProviderVerdict.from_dict(json.loads(payload_json))
            expiry = datetime.fromisoformat(str(expires_at))
        except (ValueError, KeyError, TypeError):
            self.delete(provider, ioc_type, value_norm)
            return None
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=UTC)
        return CacheEntry(verdict=verdict, expires_at=expiry)

    def put(self, verdict: ProviderVerdict, *, ttl: timedelta) -> CacheEntry:
        if ttl <= timedelta(0):
            raise ValueError("ttl debe ser positivo.")
        expires_at = verdict.fetched_at + ttl
        self._conn.execute(
            _UPSERT_SQL,
            (
                verdict.provider,
                verdict.value_norm,
                str(verdict.ioc_type),
                verdict.fetched_at.isoformat(),
                expires_at.isoformat(),
                "ok",
                200,
                json.dumps(verdict.to_dict(), ensure_ascii=False, separators=(",", ":")),
            ),
        )
        return CacheEntry(verdict=verdict, expires_at=expires_at)

    def delete(self, provider: str, ioc_type: IoCType, value_norm: str) -> bool:
        cursor = self._conn.execute(_DELETE_SQL, (provider, value_norm, str(ioc_type)))
        return cursor.rowcount > 0

    def purge_expired(self, now: datetime | None = None) -> int:
        moment = now or datetime.now(UTC)
        cursor = self._conn.execute(_PURGE_SQL, (moment.isoformat(),))
        return int(cursor.rowcount)

    def count(self) -> int:
        row = self._conn.execute(_COUNT_SQL).fetchone()
        return int(row[0]) if row is not None else 0
