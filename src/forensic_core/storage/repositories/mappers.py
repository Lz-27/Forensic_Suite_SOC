"""Mappers entre filas SQLite y entidades de dominio (F2-04).

Las columnas JSON se guardan como texto compacto y las marcas temporales como
ISO-8601 en UTC. Los mappers no tocan la base de datos: reciben una fila
(``sqlite3.Row`` o ``Mapping``) y devuelven la entidad validada por Pydantic.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import datetime
from typing import Any, TypeAlias

from forensic_core.domain.alert import Alert
from forensic_core.domain.case import Case
from forensic_core.domain.event import Event
from forensic_core.domain.finding import Finding
from forensic_core.domain.ioc import IoC

RowLike: TypeAlias = Mapping[str, Any] | sqlite3.Row

__all__ = [
    "ALERT_COLUMNS",
    "ALERT_INSERT_COLUMNS",
    "CASE_COLUMNS",
    "EVENT_COLUMNS",
    "FINDING_COLUMNS",
    "IOC_COLUMNS",
    "RowLike",
    "alert_to_params",
    "case_to_params",
    "event_to_params",
    "finding_to_params",
    "ioc_to_params",
    "row_to_alert",
    "row_to_case",
    "row_to_event",
    "row_to_finding",
    "row_to_ioc",
]

# Columnas de negocio (sin ``id``) en el orden exacto del INSERT.
ALERT_INSERT_COLUMNS = (
    "case_id",
    "rule_id",
    "event_id",
    "ts_utc",
    "severity",
    "status",
    "assignee_id",
    "title",
    "description",
    "technique_ids",
    "risk_score",
    "confidence",
    "dedup_key",
    "created_at",
    "updated_at",
)
ALERT_COLUMNS = ("id", *ALERT_INSERT_COLUMNS)

CASE_INSERT_COLUMNS = (
    "case_number",
    "title",
    "client",
    "lead_user_id",
    "status",
    "priority",
    "classification",
    "description",
    "created_at",
    "closed_at",
)
CASE_COLUMNS = ("id", *CASE_INSERT_COLUMNS)

EVENT_INSERT_COLUMNS = (
    "case_id",
    "batch_id",
    "evidence_id",
    "ts_utc",
    "ts_raw",
    "ingested_at",
    "source_type",
    "parser",
    "host",
    "user_name",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "action",
    "outcome",
    "severity",
    "message",
    "raw",
    "fields_json",
    "rule_ids",
    "technique_ids",
)
EVENT_COLUMNS = ("id", *EVENT_INSERT_COLUMNS)

FINDING_INSERT_COLUMNS = (
    "case_id",
    "category",
    "title",
    "severity",
    "control_ref",
    "evidence_ref",
    "description",
    "remediation",
    "status",
    "created_at",
)
FINDING_COLUMNS = ("id", *FINDING_INSERT_COLUMNS)

IOC_INSERT_COLUMNS = (
    "case_id",
    "type",
    "value",
    "value_norm",
    "first_seen",
    "last_seen",
    "count",
    "risk_score",
    "confidence",
    "classification",
    "sources_json",
    "score_breakdown_json",
)
IOC_COLUMNS = ("id", *IOC_INSERT_COLUMNS)


# ── Utilidades de serialización ───────────────────────────────────────────────


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return default
    return parsed if isinstance(parsed, type(default)) else default


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _ip_text(value: Any) -> str | None:
    return str(value) if value is not None else None


# ── Event ─────────────────────────────────────────────────────────────────────


def event_to_params(event: Event) -> tuple[Any, ...]:
    """Devuelve los valores de ``EVENT_INSERT_COLUMNS`` en orden."""

    return (
        event.case_id,
        event.batch_id,
        event.evidence_id,
        _iso(event.ts_utc),
        event.ts_raw,
        _iso(event.ingested_at),
        str(event.source_type),
        event.parser,
        event.host,
        event.user_name,
        _ip_text(event.src_ip),
        _ip_text(event.dst_ip),
        event.src_port,
        event.dst_port,
        event.protocol,
        event.action,
        str(event.outcome),
        str(event.severity),
        event.message,
        event.raw,
        _dumps(event.fields),
        _dumps(event.rule_ids),
        _dumps(event.technique_ids),
    )


def row_to_event(row: RowLike) -> Event:
    data = dict(row)
    data["fields"] = _loads(data.pop("fields_json", None), {})
    data["rule_ids"] = _loads(data.pop("rule_ids", None), [])
    data["technique_ids"] = _loads(data.pop("technique_ids", None), [])
    return Event.model_validate(data)


# ── Case ──────────────────────────────────────────────────────────────────────


def case_to_params(case: Case) -> tuple[Any, ...]:
    return (
        case.case_number,
        case.title,
        case.client,
        case.lead_user_id,
        str(case.status),
        str(case.priority),
        case.classification,
        case.description,
        _iso(case.created_at),
        _iso(case.closed_at),
    )


def row_to_case(row: RowLike) -> Case:
    return Case.model_validate(dict(row))


# ── Alert ─────────────────────────────────────────────────────────────────────


def alert_to_params(alert: Alert) -> tuple[Any, ...]:
    return (
        alert.case_id,
        alert.rule_id,
        alert.event_id,
        _iso(alert.ts_utc),
        str(alert.severity),
        str(alert.status),
        alert.assignee_id,
        alert.title,
        alert.description,
        _dumps(alert.technique_ids),
        alert.risk_score,
        alert.confidence,
        alert.dedup_key,
        _iso(alert.created_at),
        _iso(alert.updated_at),
    )


def row_to_alert(row: RowLike) -> Alert:
    data = dict(row)
    data["technique_ids"] = _loads(data.pop("technique_ids", None), [])
    return Alert.model_validate(data)


# ── Finding ───────────────────────────────────────────────────────────────────


def finding_to_params(finding: Finding) -> tuple[Any, ...]:
    return (
        finding.case_id,
        finding.category,
        finding.title,
        str(finding.severity),
        finding.control_ref,
        finding.evidence_ref,
        finding.description,
        finding.remediation,
        str(finding.status),
        _iso(finding.created_at),
    )


def row_to_finding(row: RowLike) -> Finding:
    return Finding.model_validate(dict(row))


# ── IoC ───────────────────────────────────────────────────────────────────────


def ioc_to_params(ioc: IoC) -> tuple[Any, ...]:
    return (
        ioc.case_id,
        str(ioc.type),
        ioc.value,
        ioc.value_norm,
        _iso(ioc.first_seen),
        _iso(ioc.last_seen),
        ioc.count,
        ioc.risk_score,
        ioc.confidence,
        ioc.classification,
        _dumps(ioc.sources),
        _dumps(ioc.score_breakdown),
    )


def row_to_ioc(row: RowLike) -> IoC:
    data = dict(row)
    data["sources"] = _loads(data.pop("sources_json", None), [])
    data["score_breakdown"] = _loads(data.pop("score_breakdown_json", None), {})
    return IoC.model_validate(data)
