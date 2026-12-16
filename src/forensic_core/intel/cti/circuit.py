"""Circuit breaker por proveedor CTI (F4-05)."""

from __future__ import annotations

import time
from collections.abc import Callable

__all__ = ["CircuitBreaker"]


class CircuitBreaker:
    """Abre el circuito tras N fallos consecutivos y lo reintenta tras un enfriamiento."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold debe ser >= 1.")
        if recovery_timeout < 0:
            raise ValueError("recovery_timeout debe ser >= 0.")
        self._threshold = failure_threshold
        self._recovery = recovery_timeout
        self._clock = clock
        self._failures = 0
        self._open_until = 0.0

    @property
    def failures(self) -> int:
        return self._failures

    @property
    def is_open(self) -> bool:
        return self._clock() < self._open_until

    def allow(self) -> bool:
        return not self.is_open

    def record_success(self) -> None:
        self._failures = 0
        self._open_until = 0.0

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self._threshold:
            self._open_until = self._clock() + self._recovery
            self._failures = 0
