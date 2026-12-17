"""Scoring de riesgo explicable y determinista (F4-08).

El modelo se describe en YAML (``resources/scoring.yaml``) y el resultado
incluye el desglose completo: puntuación por componente, contribución de cada
señal y confianza según los datos disponibles. El score final se acota a
``0..scale`` y se redondea a entero para persistirlo en ``iocs.risk_score``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "DEFAULT_SCORING_PATH",
    "ComponentContribution",
    "ComponentSpec",
    "RiskAssessment",
    "RiskScorer",
    "ScoringConfig",
    "SignalContribution",
    "SignalSpec",
    "default_scoring_config",
    "load_scoring_config",
]

DEFAULT_SCORING_PATH = Path(__file__).with_name("resources") / "scoring.yaml"


@dataclass(frozen=True, slots=True)
class SignalSpec:
    """Señal de entrada con su peso y su forma de normalización."""

    name: str
    weight: float = 1.0
    max_value: float | None = None
    values: Mapping[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("La señal necesita un nombre.")
        if self.weight <= 0:
            raise ValueError(f"La señal {self.name!r} debe tener weight > 0.")
        if self.max_value is not None and self.max_value <= 0:
            raise ValueError(f"La señal {self.name!r} debe tener max > 0.")
        if any(value < 0 or value > 1 for value in self.values.values()):
            raise ValueError(f"Los valores de {self.name!r} deben estar en 0..1.")


@dataclass(frozen=True, slots=True)
class ComponentSpec:
    """Agrupación ponderada de señales."""

    name: str
    weight: float
    inputs: tuple[SignalSpec, ...]

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("El componente necesita un nombre.")
        if self.weight <= 0:
            raise ValueError(f"El componente {self.name!r} debe tener weight > 0.")
        if not self.inputs:
            raise ValueError(f"El componente {self.name!r} no tiene señales.")


@dataclass(frozen=True, slots=True)
class ScoringConfig:
    """Modelo completo de scoring validado al construirse."""

    version: int
    components: tuple[ComponentSpec, ...]
    scale: float = 100.0

    def __post_init__(self) -> None:
        if self.version < 1:
            raise ValueError("version debe ser >= 1.")
        if self.scale <= 0:
            raise ValueError("scale debe ser > 0.")
        if not self.components:
            raise ValueError("El modelo necesita al menos un componente.")
        names = [component.name for component in self.components]
        if len(names) != len(set(names)):
            raise ValueError("Los componentes deben tener nombres únicos.")


@dataclass(frozen=True, slots=True)
class SignalContribution:
    """Detalle de una señal dentro del desglose."""

    name: str
    raw: Any
    normalized: float
    weight: float
    contribution: float
    missing: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "raw": _jsonable(self.raw),
            "normalized": round(self.normalized, 6),
            "weight": self.weight,
            "contribution": round(self.contribution, 6),
            "missing": self.missing,
        }


@dataclass(frozen=True, slots=True)
class ComponentContribution:
    """Detalle de un componente y sus señales."""

    name: str
    weight: float
    score: float
    points: float
    inputs: tuple[SignalContribution, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "weight": self.weight,
            "score": round(self.score, 6),
            "points": round(self.points, 6),
            "inputs": [item.to_dict() for item in self.inputs],
        }


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Resultado inmutable y serializable de puntuar un indicador."""

    score: int
    confidence: float
    version: int
    components: tuple[ComponentContribution, ...] = ()
    missing: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "confidence": round(self.confidence, 6),
            "version": self.version,
            "missing": list(self.missing),
            "components": [component.to_dict() for component in self.components],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    def explain(self) -> str:
        lines = [f"score={self.score} confidence={self.confidence:.2f}"]
        for component in self.components:
            lines.append(f"- {component.name}: {component.points:.2f} pts")
            for item in component.inputs:
                state = "sin datos" if item.missing else f"{item.normalized:.2f}"
                lines.append(f"  · {item.name}={state} (+{item.contribution:.2f})")
        return "\n".join(lines)


class RiskScorer:
    """Aplica un ``ScoringConfig`` a un mapa de señales."""

    def __init__(self, config: ScoringConfig | None = None) -> None:
        self._config = config or default_scoring_config()

    @property
    def config(self) -> ScoringConfig:
        return self._config

    def score(self, signals: Mapping[str, Any]) -> RiskAssessment:
        total_weight = sum(component.weight for component in self._config.components)
        total_points = 0.0
        observed_weight = 0.0
        components: list[ComponentContribution] = []
        missing: list[str] = []

        for component in self._config.components:
            input_weight = sum(spec.weight for spec in component.inputs)
            accumulated = 0.0
            provided_weight = 0.0
            contributions: list[SignalContribution] = []
            for spec in component.inputs:
                raw = signals.get(spec.name)
                normalized = _normalize(spec, raw)
                contribution = spec.weight * normalized
                is_missing = raw is None
                if is_missing:
                    missing.append(spec.name)
                else:
                    provided_weight += spec.weight
                accumulated += contribution
                contributions.append(
                    SignalContribution(
                        name=spec.name,
                        raw=raw,
                        normalized=normalized,
                        weight=spec.weight,
                        contribution=contribution,
                        missing=is_missing,
                    )
                )
            component_score = accumulated / input_weight if input_weight else 0.0
            points = component.weight * component_score / total_weight * self._config.scale
            total_points += points
            observed_weight += component.weight * (provided_weight / input_weight)
            components.append(
                ComponentContribution(
                    name=component.name,
                    weight=component.weight,
                    score=component_score,
                    points=points,
                    inputs=tuple(contributions),
                )
            )

        bounded = min(max(total_points, 0.0), self._config.scale)
        confidence = min(max(observed_weight / total_weight, 0.0), 1.0)
        return RiskAssessment(
            score=round(bounded),
            confidence=confidence,
            version=self._config.version,
            components=tuple(components),
            missing=tuple(missing),
        )


def load_scoring_config(path: str | Path | None = None) -> ScoringConfig:
    """Carga y valida un modelo YAML; sin ruta usa el empaquetado."""

    source = Path(path) if path is not None else DEFAULT_SCORING_PATH
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise ValueError("El modelo de scoring debe ser un objeto YAML.")
    components_payload = payload.get("components")
    if not isinstance(components_payload, list) or not components_payload:
        raise ValueError("El modelo de scoring necesita componentes.")
    components = tuple(_component_from_dict(item) for item in components_payload)
    return ScoringConfig(
        version=int(payload.get("version", 1)),
        scale=float(payload.get("scale", 100)),
        components=components,
    )


@lru_cache(maxsize=1)
def default_scoring_config() -> ScoringConfig:
    """Modelo empaquetado, cargado una sola vez."""

    return load_scoring_config()


def _component_from_dict(payload: Any) -> ComponentSpec:
    if not isinstance(payload, Mapping):
        raise ValueError("Componente de scoring inválido.")
    inputs_payload = payload.get("inputs")
    if not isinstance(inputs_payload, list) or not inputs_payload:
        raise ValueError("Cada componente necesita una lista de inputs.")
    signals = tuple(_signal_from_dict(item) for item in inputs_payload)
    return ComponentSpec(
        name=str(payload.get("name", "")),
        weight=float(payload.get("weight", 0)),
        inputs=signals,
    )


def _signal_from_dict(payload: Any) -> SignalSpec:
    if not isinstance(payload, Mapping):
        raise ValueError("Señal de scoring inválida.")
    raw_values = payload.get("values", {})
    if not isinstance(raw_values, Mapping):
        raise ValueError("El campo values debe ser un objeto.")
    values = {str(key).strip().lower(): float(value) for key, value in raw_values.items()}
    max_value = payload.get("max")
    return SignalSpec(
        name=str(payload.get("name", "")),
        weight=float(payload.get("weight", 1)),
        max_value=float(max_value) if max_value is not None else None,
        values=values,
    )


def _normalize(spec: SignalSpec, raw: Any) -> float:
    if raw is None:
        return 0.0
    if spec.values:
        key = str(raw).strip().lower()
        return spec.values.get(key, 0.0)
    try:
        number = float(raw)
    except (TypeError, ValueError):
        return 0.0
    if spec.max_value is not None:
        number /= spec.max_value
    return min(max(number, 0.0), 1.0)


def _jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)
