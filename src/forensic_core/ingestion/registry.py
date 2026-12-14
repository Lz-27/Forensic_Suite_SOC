"""Registry de parsers con puntuación de confianza (F3-01).

El registry no conoce formatos concretos: cada parser declara ``sniff()`` y el
registry elige el de mayor puntuación, registrando el motivo para auditoría.
Los empates se resuelven por orden de registro, de modo que un parser
especializado registrado antes gana al genérico.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from forensic_core.ports.parsing import ParseContext, Parser, RawEvent

__all__ = ["ParserChoice", "ParserRegistry", "read_head"]

_LOGGER = logging.getLogger(__name__)
_DEFAULT_HEAD_BYTES = 512
_MIN_SCORE = 0.05


@dataclass(frozen=True, slots=True)
class ParserChoice:
    """Parser seleccionado con su puntuación y el motivo del sniffer."""

    parser: Parser
    score: float
    reason: str


def read_head(path: str | Path, size: int = _DEFAULT_HEAD_BYTES) -> bytes:
    """Lee una cabecera acotada sin cargar el archivo completo."""

    if size < 1:
        raise ValueError("size debe ser >= 1.")
    with Path(path).open("rb") as handle:
        return handle.read(size)


class ParserRegistry:
    """Colección ordenada de parsers con selección por mejor puntuación."""

    def __init__(self, parsers: Iterable[Parser] = (), *, min_score: float = _MIN_SCORE) -> None:
        if not 0.0 <= min_score <= 1.0:
            raise ValueError("min_score debe estar entre 0.0 y 1.0.")
        self.min_score = min_score
        self._parsers: dict[str, Parser] = {}
        for parser in parsers:
            self.register(parser)

    def __len__(self) -> int:
        return len(self._parsers)

    @property
    def parsers(self) -> tuple[Parser, ...]:
        """Parsers en orden de registro."""

        return tuple(self._parsers.values())

    def register(self, parser: Parser) -> None:
        """Añade un parser; el nombre debe ser único y no vacío."""

        name = getattr(parser, "name", "")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("El parser debe declarar un nombre no vacío.")
        if name in self._parsers:
            raise ValueError(f"Ya existe un parser llamado {name!r}.")
        self._parsers[name] = parser

    def unregister(self, name: str) -> bool:
        return self._parsers.pop(name, None) is not None

    def choose(self, head: bytes, path: Path) -> ParserChoice | None:
        """Selecciona el parser con mayor puntuación por encima del umbral."""

        best: ParserChoice | None = None
        for parser in self._parsers.values():
            try:
                score = float(parser.sniff(head, path))
            except Exception:  # un sniffer defectuoso no debe tumbar la ingesta
                _LOGGER.exception("El sniffer de %s falló", parser.name)
                continue
            if score < self.min_score:
                continue
            reason = getattr(parser, "last_sniff_reason", "") or f"score={score:.2f}"
            if best is None or score > best.score:
                best = ParserChoice(parser=parser, score=score, reason=reason)
        return best

    def parse_file(
        self,
        path: str | Path,
        ctx: ParseContext,
        *,
        head_bytes: int = _DEFAULT_HEAD_BYTES,
        choice: ParserChoice | None = None,
    ) -> Iterator[RawEvent]:
        """Selecciona un parser y delega el streaming del archivo.

        No se leen ``bytes`` completos: solo la cabecera para el sniffing.
        """

        source = Path(path)
        selected = choice or self.choose(read_head(source, head_bytes), source)
        if selected is None:
            raise LookupError(f"Ningún parser reconoce {source}.")
        with source.open("rb") as stream:
            yield from selected.parser.parse(stream, ctx)
