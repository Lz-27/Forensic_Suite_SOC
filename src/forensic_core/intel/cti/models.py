"""Modelos de Threat Intelligence: veredictos, caché y resultado (F4-05)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from forensic_core.domain.ioc import IoCType

__all__ = [
    "CacheEntry",
    "CtiEnrichment",
    "EnrichmentStatus",
    "ProviderVerdict",
]


class EnrichmentStatus(StrEnum):
    """Procedencia del resultado de enriquecimiento."""

    FRESH = "fresh"
    STALE = "stale"
    OFFLINE = "offline"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ProviderVerdict:
    """Respuesta normalizada de un proveedor CTI."""

    provider: str
    ioc_type: IoCType
    value_norm: str
    fetched_at: datetime
    malicious: bool | None = None
    score: float | None = None
    confidence: float = 0.0
    classification: str | None = None
    tags: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.provider:
            raise ValueError("El veredicto necesita proveedor.")
        if self.score is not None and not 0.0 <= self.score <= 1.0:
            raise ValueError("score debe estar en 0..1.")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence debe estar en 0..1.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "ioc_type": str(self.ioc_type),
            "value_norm": self.value_norm,
            "fetched_at": self.fetched_at.isoformat(),
            "malicious": self.malicious,
            "score": self.score,
            "confidence": self.confidence,
            "classification": self.classification,
            "tags": list(self.tags),
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ProviderVerdict:
        return cls(
            provider=str(payload["provider"]),
            ioc_type=IoCType(payload["ioc_type"]),
            value_norm=str(payload["value_norm"]),
            fetched_at=datetime.fromisoformat(str(payload["fetched_at"])),
            malicious=payload.get("malicious"),
            score=payload.get("score"),
            confidence=float(payload.get("confidence", 0.0)),
            classification=payload.get("classification"),
            tags=tuple(payload.get("tags", ())),
            details=dict(payload.get("details", {})),
        )


@dataclass(frozen=True, slots=True)
class CacheEntry:
    """Veredicto cacheado con su fecha de expiración."""

    verdict: ProviderVerdict
    expires_at: datetime

    def is_fresh(self, now: datetime) -> bool:
        return now < self.expires_at


@dataclass(frozen=True, slots=True)
class CtiEnrichment:
    """Resultado agregado para un indicador."""

    ioc_type: IoCType
    value_norm: str
    status: EnrichmentStatus
    verdicts: tuple[ProviderVerdict, ...] = ()
    as_of: datetime | None = None
    cached: bool = False
    errors: tuple[str, ...] = ()

    @property
    def malicious(self) -> bool:
        return any(verdict.malicious is True for verdict in self.verdicts)

    @property
    def classification(self) -> str | None:
        ranking = {"malicious": 4, "suspicious": 3, "unknown": 2, "benign": 1}
        best: str | None = None
        best_rank = 0
        for verdict in self.verdicts:
            if verdict.classification is None:
                continue
            rank = ranking.get(verdict.classification, 0)
            if rank > best_rank:
                best, best_rank = verdict.classification, rank
        return best

    def scoring_signals(self) -> dict[str, Any]:
        """Traduce los veredictos a las señales del modelo de scoring."""

        signals: dict[str, Any] = {}
        for verdict in self.verdicts:
            details = verdict.details
            if verdict.provider == "virustotal" and "malicious" in details:
                signals["vt_positives"] = details["malicious"]
            elif verdict.provider == "abuseipdb" and "abuse_confidence" in details:
                signals["abuse_confidence"] = details["abuse_confidence"]
                if details.get("is_tor"):
                    signals["is_tor"] = True
            elif verdict.provider == "greynoise" and verdict.classification:
                signals["greynoise_classification"] = verdict.classification
        return signals

    def to_dict(self) -> dict[str, Any]:
        return {
            "ioc_type": str(self.ioc_type),
            "value_norm": self.value_norm,
            "status": str(self.status),
            "as_of": self.as_of.isoformat() if self.as_of else None,
            "cached": self.cached,
            "malicious": self.malicious,
            "classification": self.classification,
            "errors": list(self.errors),
            "verdicts": [verdict.to_dict() for verdict in self.verdicts],
        }
