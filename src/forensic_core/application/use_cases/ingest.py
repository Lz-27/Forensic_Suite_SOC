"""Caso de uso de ingesta: normalizar eventos crudos y persistirlos (F2-06)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from forensic_core.domain.event import Event
from forensic_core.domain.result import Result
from forensic_core.ingestion.normalizer import EventNormalizer
from forensic_core.ingestion.pipeline import IngestionPipeline
from forensic_core.ports.parsing import ParseContext, RawEvent
from forensic_core.storage.repositories.event_repository import EventRepository

__all__ = ["IngestEventsUseCase", "IngestStats"]


@dataclass(frozen=True, slots=True)
class IngestStats:
    """Resumen de una ejecución de ingesta."""

    received: int = 0
    stored: int = 0
    rejected: int = 0
    skipped: bool = False
    errors: tuple[str, ...] = field(default_factory=tuple)


class IngestEventsUseCase:
    """Normaliza un flujo de ``RawEvent`` y lo guarda en bloque.

    La idempotencia es por lote: si el lote ya contiene eventos, una segunda
    ejecución no vuelve a insertar. Esto evita duplicados al reprocesar la
    misma evidencia sin necesitar una clave única por evento.
    """

    def __init__(self, normalizer: EventNormalizer, repository: EventRepository) -> None:
        self._normalizer = normalizer
        self._repository = repository

    def execute(
        self,
        raw_events: Iterable[RawEvent],
        ctx: ParseContext,
        *,
        skip_if_batch_populated: bool = True,
    ) -> IngestStats:
        if skip_if_batch_populated and self._repository.count(
            case_id=ctx.case_id, batch_id=ctx.batch_id
        ):
            return IngestStats(skipped=True)

        events: list[Event] = []
        errors: list[str] = []
        received = 0
        for raw in raw_events:
            received += 1
            result: Result[Event] = self._normalizer.normalize(raw, ctx)
            if result.success:
                events.append(result.unwrap())
            else:
                errors.append(result.error.message if result.error is not None else "error")

        stored = self._repository.add_many(events)
        return IngestStats(
            received=received,
            stored=stored,
            rejected=received - stored,
            errors=tuple(errors),
        )

    def execute_paths(
        self,
        sources: Iterable[str | Path],
        ctx: ParseContext,
        *,
        pipeline: IngestionPipeline | None = None,
        skip_if_batch_populated: bool = True,
    ) -> IngestStats:
        """Detecta formatos, expande comprimidos e ingiere los eventos hallados.

        Los archivos que no se pueden procesar quedan en la cuarentena del
        ``pipeline`` (si se configuró) sin abortar el resto del lote. Para
        obtener el informe completo use ``IngestionPipeline.run``.
        """

        active = pipeline or IngestionPipeline()
        raw_events = (raw for _, raw in active.iter_events(sources, ctx))
        return self.execute(
            raw_events,
            ctx,
            skip_if_batch_populated=skip_if_batch_populated,
        )
