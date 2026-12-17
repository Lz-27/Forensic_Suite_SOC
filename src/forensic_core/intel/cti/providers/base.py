"""Contrato común de proveedores CTI (F4-06)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from datetime import datetime
from typing import Any, ClassVar

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.cti.models import ProviderVerdict
from forensic_core.intel.cti.transport import HttpRequest, HttpResponse

__all__ = ["BaseProvider", "ProviderError", "dig"]


class ProviderError(ValueError):
    """Respuesta no interpretable o no aplicable al proveedor."""


class BaseProvider(ABC):
    """Base con clave de API, tipos soportados y construcción del veredicto."""

    name: ClassVar[str]
    supported: ClassVar[frozenset[IoCType]] = frozenset()
    requires_key: ClassVar[bool] = True

    def __init__(self, api_key: str | None = None) -> None:
        self._api_key = (api_key or "").strip() or None

    @property
    def enabled(self) -> bool:
        if self.requires_key:
            return self._api_key is not None
        return True

    @property
    def api_key(self) -> str | None:
        return self._api_key

    def supports(self, ioc_type: IoCType) -> bool:
        return ioc_type in self.supported

    @abstractmethod
    def build_request(self, ioc_type: IoCType, value_norm: str) -> HttpRequest:
        """Construye la petición HTTP para el indicador."""

    @abstractmethod
    def parse(
        self,
        ioc_type: IoCType,
        value_norm: str,
        response: HttpResponse,
        *,
        fetched_at: datetime,
    ) -> ProviderVerdict:
        """Convierte la respuesta en un veredicto normalizado."""

    def _verdict(
        self,
        ioc_type: IoCType,
        value_norm: str,
        fetched_at: datetime,
        *,
        malicious: bool | None,
        score: float | None,
        confidence: float,
        classification: str | None,
        details: Mapping[str, Any] | None = None,
        tags: tuple[str, ...] = (),
    ) -> ProviderVerdict:
        return ProviderVerdict(
            provider=self.name,
            ioc_type=ioc_type,
            value_norm=value_norm,
            fetched_at=fetched_at,
            malicious=malicious,
            score=score,
            confidence=confidence,
            classification=classification,
            tags=tags,
            details=dict(details or {}),
        )


def dig(payload: Any, *keys: str | int, default: Any = None) -> Any:
    """Acceso seguro a diccionarios/listas anidados."""

    current = payload
    for key in keys:
        try:
            current = current[key]
        except (KeyError, IndexError, TypeError):
            return default
    return current


def classify_score(score: float) -> str:
    if score >= 0.75:
        return "malicious"
    if score >= 0.25:
        return "suspicious"
    if score > 0:
        return "benign"
    return "unknown"
