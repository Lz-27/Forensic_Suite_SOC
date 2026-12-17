"""Repositorio de indicadores de compromiso (F2-04)."""

from __future__ import annotations

from collections.abc import Iterable

from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.storage.repositories.base import RepositoryBase
from forensic_core.storage.repositories.mappers import (
    IOC_INSERT_COLUMNS,
    ioc_to_params,
    row_to_ioc,
)

__all__ = ["IoCRepository"]

_INSERT_SQL = (
    f"INSERT INTO iocs ({', '.join(IOC_INSERT_COLUMNS)}) "  # nosec B608
    f"VALUES ({', '.join('?' for _ in IOC_INSERT_COLUMNS)})"
)
_UPSERT_SQL = (
    f"INSERT INTO iocs ({', '.join(IOC_INSERT_COLUMNS)}) "  # nosec B608
    f"VALUES ({', '.join('?' for _ in IOC_INSERT_COLUMNS)}) "
    "ON CONFLICT(case_id, type, value_norm) DO UPDATE SET "
    "value = excluded.value, "
    "first_seen = excluded.first_seen, "
    "last_seen = excluded.last_seen, "
    "count = excluded.count, "
    "risk_score = excluded.risk_score, "
    "confidence = excluded.confidence, "
    "classification = excluded.classification, "
    "sources_json = excluded.sources_json, "
    "score_breakdown_json = excluded.score_breakdown_json"
)
_SELECT_SQL = "SELECT * FROM iocs WHERE id = ?"
_SELECT_BY_VALUE_SQL = """
    SELECT * FROM iocs WHERE case_id = ? AND type = ? AND value_norm = ?
"""
_LIST_SQL = """
    SELECT * FROM iocs
    WHERE case_id = :case_id
      AND (:type IS NULL OR type = :type)
    ORDER BY risk_score DESC, count DESC, id DESC
    LIMIT :limit OFFSET :offset
"""
_DELETE_SQL = "DELETE FROM iocs WHERE id = ?"
_COUNT_SQL = """
    SELECT COUNT(*) FROM iocs
    WHERE case_id = :case_id
      AND (:type IS NULL OR type = :type)
"""


class IoCRepository(RepositoryBase):
    """Acceso parametrizado a la tabla ``iocs``."""

    def add(self, ioc: IoC) -> IoC:
        ioc.id = self._insert(_INSERT_SQL, ioc_to_params(ioc))
        return ioc

    def add_many(self, iocs: Iterable[IoC]) -> int:
        rows = [ioc_to_params(ioc) for ioc in iocs]
        if not rows:
            return 0
        self._conn.executemany(_INSERT_SQL, rows)
        return len(rows)

    def upsert(self, ioc: IoC) -> IoC:
        """Inserta o reemplaza por ``(case_id, type, value_norm)``."""

        self._conn.execute(_UPSERT_SQL, ioc_to_params(ioc))
        stored = self.get_by_value(ioc.case_id, ioc.type, ioc.value_norm)
        return stored if stored is not None else ioc

    def get(self, entity_id: int) -> IoC | None:
        row = self._fetchone(_SELECT_SQL, (entity_id,))
        return row_to_ioc(row) if row is not None else None

    def get_by_value(self, case_id: int, ioc_type: IoCType, value_norm: str) -> IoC | None:
        row = self._fetchone(_SELECT_BY_VALUE_SQL, (case_id, str(ioc_type), value_norm))
        return row_to_ioc(row) if row is not None else None

    def list(
        self,
        *,
        case_id: int,
        type: IoCType | str | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[IoC]:
        if limit < 1:
            raise ValueError("limit debe ser >= 1.")
        if offset < 0:
            raise ValueError("offset debe ser >= 0.")
        rows = self._fetchall(
            _LIST_SQL,
            {
                "case_id": case_id,
                "type": str(type) if type is not None else None,
                "limit": limit,
                "offset": offset,
            },
        )
        return [row_to_ioc(row) for row in rows]

    def count(self, *, case_id: int, type: IoCType | str | None = None) -> int:
        row = self._fetchone(
            _COUNT_SQL,
            {"case_id": case_id, "type": str(type) if type is not None else None},
        )
        return int(row[0]) if row is not None else 0

    def delete(self, entity_id: int) -> bool:
        return self._delete(_DELETE_SQL, entity_id)
