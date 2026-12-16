"""F2-04: repositorio de IoCs y upsert idempotente."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.ioc import IoC, IoCType
from forensic_core.storage.connection import Database
from forensic_core.storage.repositories.ioc_repository import IoCRepository

pytestmark = pytest.mark.integration

TS = datetime(2026, 1, 1, tzinfo=UTC)


def _seed_case(database: Database, number: str = "CASE-001") -> int:
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO cases (case_number, title, created_at) VALUES (?, 'Caso', ?)",
            (number, TS.isoformat()),
        )
        return int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])


def _ioc(
    case_id: int,
    *,
    value: str = "10.0.0.5",
    ioc_type: IoCType = IoCType.IPV4,
    risk: int = 0,
    count: int = 1,
    offset: int = 0,
) -> IoC:
    return IoC(
        case_id=case_id,
        type=ioc_type,
        value=value,
        value_norm=value.lower(),
        first_seen=TS,
        last_seen=TS + timedelta(minutes=offset),
        risk_score=risk,
        count=count,
        sources=["manual"],
    )


def test_add_and_get(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        stored = IoCRepository(conn).add(_ioc(case_id))

    assert stored.id is not None
    with core_database.transaction() as conn:
        loaded = IoCRepository(conn).get(stored.id)

    assert loaded is not None
    assert loaded.model_dump(exclude={"id"}) == stored.model_dump(exclude={"id"})


def test_get_by_value(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        IoCRepository(conn).add(_ioc(case_id, value="evil.example.com", ioc_type=IoCType.DOMAIN))

    with core_database.transaction() as conn:
        repo = IoCRepository(conn)
        found = repo.get_by_value(case_id, IoCType.DOMAIN, "evil.example.com")
        missing = repo.get_by_value(case_id, IoCType.DOMAIN, "other.example.com")

    assert found is not None and found.value == "evil.example.com"
    assert missing is None


def test_upsert_updates_existing_row(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        repo = IoCRepository(conn)
        first = repo.upsert(_ioc(case_id, risk=10, count=1, offset=0))
        second = repo.upsert(_ioc(case_id, risk=90, count=4, offset=30))
        total = repo.count(case_id=case_id)

    assert first.id is not None
    assert second.id == first.id
    assert second.risk_score == 90
    assert total == 1


def test_list_filters_by_type_and_orders_by_risk(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        repo = IoCRepository(conn)
        repo.add(_ioc(case_id, value="10.0.0.5", risk=10))
        repo.add(_ioc(case_id, value="10.0.0.6", risk=80))
        repo.add(_ioc(case_id, value="evil.example.com", ioc_type=IoCType.DOMAIN, risk=50))

    with core_database.transaction() as conn:
        repo = IoCRepository(conn)
        ips = repo.list(case_id=case_id, type=IoCType.IPV4)
        all_iocs = repo.list(case_id=case_id)
        domain_count = repo.count(case_id=case_id, type=IoCType.DOMAIN)

    assert [ioc.value for ioc in ips] == ["10.0.0.6", "10.0.0.5"]
    assert [ioc.value for ioc in all_iocs] == ["10.0.0.6", "evil.example.com", "10.0.0.5"]
    assert domain_count == 1


def test_delete_and_pagination_guard(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    with core_database.transaction() as conn:
        stored = IoCRepository(conn).add(_ioc(case_id))
        repo = IoCRepository(conn)
        assert repo.delete(stored.id or 0) is True
        assert repo.get(stored.id or 0) is None
        with pytest.raises(ValueError):
            repo.list(case_id=case_id, limit=0)


def test_score_breakdown_survives_upsert(core_database: Database) -> None:
    case_id = _seed_case(core_database)
    breakdown = {"score": 71, "confidence": 1.0, "components": [{"name": "reputation"}]}
    ioc = _ioc(case_id, risk=71)
    ioc.score_breakdown = breakdown

    with core_database.transaction() as conn:
        repo = IoCRepository(conn)
        stored = repo.upsert(ioc)
        updated = _ioc(case_id, risk=90)
        updated.score_breakdown = {"score": 90}
        repo.upsert(updated)

    with core_database.transaction() as conn:
        loaded = IoCRepository(conn).get_by_value(case_id, IoCType.IPV4, "10.0.0.5")

    assert stored.score_breakdown == breakdown
    assert loaded is not None
    assert loaded.risk_score == 90
    assert loaded.score_breakdown == {"score": 90}
