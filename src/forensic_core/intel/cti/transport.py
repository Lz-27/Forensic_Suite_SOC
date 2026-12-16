"""Transporte HTTP inyectable para CTI (F4-05).

El cliente depende de ``HttpTransport``, no de ``httpx``. En producción se usa
``HttpxTransport`` (dependencia opcional del extra ``intel``); en pruebas se
inyecta un transporte falso, de modo que ningún test toca la red.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

__all__ = [
    "HttpRequest",
    "HttpResponse",
    "HttpTransport",
    "HttpxTransport",
    "TransportError",
]


class TransportError(RuntimeError):
    """Fallo de red o de protocolo que el cliente puede reintentar."""


@dataclass(frozen=True, slots=True)
class HttpRequest:
    """Petición HTTP independiente del cliente concreto."""

    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    params: Mapping[str, str] = field(default_factory=dict)
    json_body: Mapping[str, Any] | None = None
    form_body: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """Respuesta HTTP con cuerpo en bytes."""

    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransportError("Respuesta JSON inválida.") from exc


class HttpTransport(Protocol):
    """Contrato mínimo que implementa cualquier transporte."""

    async def send(self, request: HttpRequest, *, timeout: float) -> HttpResponse: ...

    async def close(self) -> None: ...


class HttpxTransport:
    """Transporte real basado en ``httpx.AsyncClient`` (import perezoso)."""

    def __init__(self) -> None:
        self._client: Any = None

    async def send(self, request: HttpRequest, *, timeout: float) -> HttpResponse:
        client = self._get_client()
        try:
            response = await client.request(
                request.method,
                request.url,
                headers=dict(request.headers),
                params=dict(request.params),
                json=request.json_body,
                data=request.form_body,
                timeout=timeout,
            )
        except Exception as exc:  # httpx.HTTPError sin importar el paquete en tests
            raise TransportError(str(exc)) from exc
        return HttpResponse(
            status=response.status_code,
            body=response.content,
            headers=dict(response.headers),
        )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import httpx
            except ImportError as exc:  # pragma: no cover - extra opcional
                raise TransportError(
                    "httpx no está instalado; use el extra 'intel' o modo offline."
                ) from exc
            self._client = httpx.AsyncClient(follow_redirects=True)
        return self._client
