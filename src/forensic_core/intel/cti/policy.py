"""Política de consulta CTI: offline, stale y datos privados (F4-07)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from forensic_core.domain.ioc import IoCType
from forensic_core.intel.ip_classifier import classify_ip

__all__ = ["CtiPolicy"]


@dataclass(frozen=True, slots=True)
class CtiPolicy:
    """Decide si se puede salir a la red y cuánto vale la caché.

    ``allow_private`` existe solo para despliegues muy controlados: por
    defecto una IP no global (privada, loopback, documentación, CGNAT…) no se
    envía nunca a un proveedor externo.
    """

    offline: bool = False
    allow_private: bool = False
    cache_ttl: timedelta = timedelta(hours=24)
    stale_ttl: timedelta = timedelta(days=30)
    timeout: float = 5.0
    max_retries: int = 2
    backoff_seconds: float = 0.25

    def __post_init__(self) -> None:
        if self.cache_ttl <= timedelta(0):
            raise ValueError("cache_ttl debe ser positivo.")
        if self.stale_ttl < timedelta(0):
            raise ValueError("stale_ttl no puede ser negativo.")
        if self.timeout <= 0:
            raise ValueError("timeout debe ser positivo.")
        if self.max_retries < 0:
            raise ValueError("max_retries debe ser >= 0.")
        if self.backoff_seconds < 0:
            raise ValueError("backoff_seconds debe ser >= 0.")

    def allows_network(self, ioc_type: IoCType, value_norm: str) -> bool:
        """``True`` solo si la consulta externa está permitida."""

        if self.offline:
            return False
        if ioc_type in {IoCType.IPV4, IoCType.IPV6} and not self.allow_private:
            try:
                return classify_ip(value_norm).is_global
            except ValueError:
                return False
        return True

    def is_stale_usable(self, age: timedelta) -> bool:
        return timedelta(0) <= age <= self.stale_ttl
