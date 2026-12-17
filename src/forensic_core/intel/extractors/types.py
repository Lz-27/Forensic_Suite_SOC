"""Tipos de datos del extractor de indicadores (F4-01)."""

from __future__ import annotations

from dataclasses import dataclass

from forensic_core.domain.ioc import IoCType

__all__ = ["ExtractedIndicator", "ExtractionOptions"]


@dataclass(frozen=True, slots=True)
class ExtractedIndicator:
    """Indicador tal y como aparece en el texto, con su posición exacta."""

    type: IoCType
    value: str
    start: int
    end: int

    def __post_init__(self) -> None:
        if not self.value:
            raise ValueError("El valor del indicador no puede estar vacío.")
        if self.start < 0 or self.end <= self.start:
            raise ValueError("Rango de posición inválido.")

    @property
    def key(self) -> tuple[IoCType, str]:
        """Clave de identidad usada para deduplicar."""

        return (self.type, self.value)

    def overlaps(self, other: ExtractedIndicator) -> bool:
        return self.start < other.end and other.start < self.end


@dataclass(frozen=True, slots=True)
class ExtractionOptions:
    """Límites y conmutadores del extractor.

    Las IP privadas se extraen siempre: la política de Threat Intelligence es
    la que decide si se envían a proveedores externos. ``allowlist`` admite
    dominios internos sin sufijo público (``corp.local``).
    """

    min_domain_labels: int = 2
    max_value_length: int = 2048
    extract_user_agents: bool = True
    extract_registry: bool = True
    extract_jwt: bool = True
    allowlist: tuple[str, ...] = ()
    denylist: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.min_domain_labels < 2:
            raise ValueError("min_domain_labels debe ser >= 2.")
        if self.max_value_length < 1:
            raise ValueError("max_value_length debe ser >= 1.")
        object.__setattr__(self, "allowlist", tuple(item.lower() for item in self.allowlist))
        object.__setattr__(self, "denylist", tuple(item.lower() for item in self.denylist))
