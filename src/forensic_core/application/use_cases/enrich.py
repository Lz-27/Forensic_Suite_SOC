"""Caso de uso de enriquecimiento: consolidar IoCs observados (F2-06)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from forensic_core.domain.ioc import IoC
from forensic_core.storage.repositories.ioc_repository import IoCRepository

__all__ = ["EnrichIoCsUseCase", "EnrichmentResult"]


@dataclass(frozen=True, slots=True)
class EnrichmentResult:
    """Conteo de IoCs procesados, creados y actualizados."""

    processed: int = 0
    created: int = 0
    updated: int = 0


class EnrichIoCsUseCase:
    """Inserta IoCs nuevos y consolida los ya existentes.

    Al reobservar un indicador se amplía la ventana temporal, se incrementa el
    contador, se conserva el mayor riesgo/confianza y se unen las fuentes sin
    duplicarlas. La identidad lógica es ``(case_id, type, value_norm)``.
    """

    def __init__(self, repository: IoCRepository) -> None:
        self._repository = repository

    def execute(self, iocs: Iterable[IoC]) -> EnrichmentResult:
        processed = created = updated = 0
        for incoming in iocs:
            processed += 1
            existing = self._repository.get_by_value(
                incoming.case_id, incoming.type, incoming.value_norm
            )
            if existing is None:
                self._repository.upsert(incoming)
                created += 1
                continue
            self._merge(existing, incoming)
            self._repository.upsert(existing)
            updated += 1
        return EnrichmentResult(processed=processed, created=created, updated=updated)

    @staticmethod
    def _merge(existing: IoC, incoming: IoC) -> None:
        existing.observe(incoming.last_seen)
        existing.first_seen = min(existing.first_seen, incoming.first_seen)
        existing.risk_score = max(existing.risk_score, incoming.risk_score)
        existing.confidence = max(existing.confidence, incoming.confidence)
        existing.sources = list(dict.fromkeys([*existing.sources, *incoming.sources]))
        if incoming.classification and not existing.classification:
            existing.classification = incoming.classification
        if incoming.score_breakdown:
            existing.score_breakdown = dict(incoming.score_breakdown)
