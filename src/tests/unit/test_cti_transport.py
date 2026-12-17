"""F4-10: transporte HTTP real con ``httpx`` simulado por módulo falso."""

from __future__ import annotations

import asyncio
import sys
from typing import Any

import pytest
from forensic_core.intel.cti.transport import (
    HttpRequest,
    HttpResponse,
    HttpxTransport,
    TransportError,
)

pytestmark = pytest.mark.unit


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        content: bytes = b"{}",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}


class _FakeAsyncClient:
    def __init__(self, **kwargs: Any) -> None:
        self.init_kwargs = kwargs
        self.calls: list[dict[str, Any]] = []
        self.closed = False
        self.response: _FakeResponse | Exception = _FakeResponse()

    async def request(self, method: str, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        if isinstance(self.response, Exception):
            raise self.response
        return self.response

    async def aclose(self) -> None:
        self.closed = True


class _FakeHttpx:
    def __init__(self) -> None:
        self.response: _FakeResponse | Exception = _FakeResponse()
        self.created: list[_FakeAsyncClient] = []

    def AsyncClient(self, **kwargs: Any) -> _FakeAsyncClient:
        client = _FakeAsyncClient(**kwargs)
        client.response = self.response
        self.created.append(client)
        return client


@pytest.fixture()
def fake_httpx(monkeypatch: pytest.MonkeyPatch) -> _FakeHttpx:
    module = _FakeHttpx()
    monkeypatch.setitem(sys.modules, "httpx", module)
    return module


def test_send_maps_request_and_response(fake_httpx: _FakeHttpx) -> None:
    fake_httpx.response = _FakeResponse(
        status_code=201, content=b'{"ok": true}', headers={"X-Test": "1"}
    )
    transport = HttpxTransport()

    request = HttpRequest(
        method="POST",
        url="https://api.example.test/v1/query",
        headers={"X-Api-Key": "secret"},
        params={"q": "8.8.8.8"},
        json_body={"limit": 1},
    )
    response = asyncio.run(transport.send(request, timeout=2.5))

    assert response.status == 201
    assert response.json() == {"ok": True}
    assert dict(response.headers) == {"X-Test": "1"}
    client = fake_httpx.created[0]
    assert client.init_kwargs == {"follow_redirects": True}
    assert client.calls == [
        {
            "method": "POST",
            "url": "https://api.example.test/v1/query",
            "headers": {"X-Api-Key": "secret"},
            "params": {"q": "8.8.8.8"},
            "json": {"limit": 1},
            "data": None,
            "timeout": 2.5,
        }
    ]


def test_send_forwards_form_body(fake_httpx: _FakeHttpx) -> None:
    transport = HttpxTransport()
    request = HttpRequest(
        method="POST",
        url="https://api.example.test/form",
        form_body={"indicator": "8.8.8.8"},
    )

    asyncio.run(transport.send(request, timeout=1.0))

    call = fake_httpx.created[0].calls[0]
    assert call["data"] == {"indicator": "8.8.8.8"}
    assert call["json"] is None


def test_send_wraps_network_errors(fake_httpx: _FakeHttpx) -> None:
    fake_httpx.response = RuntimeError("connection reset")
    transport = HttpxTransport()

    with pytest.raises(TransportError, match="connection reset"):
        asyncio.run(
            transport.send(HttpRequest(method="GET", url="https://api.example.test"), timeout=1.0)
        )


def test_close_releases_client_once(fake_httpx: _FakeHttpx) -> None:
    transport = HttpxTransport()

    asyncio.run(transport.send(HttpRequest(method="GET", url="u"), timeout=1))
    asyncio.run(transport.close())
    asyncio.run(transport.close())

    assert fake_httpx.created[0].closed is True
    assert len(fake_httpx.created) == 1


def test_missing_httpx_raises_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "httpx", None)
    transport = HttpxTransport()

    with pytest.raises(TransportError, match="httpx no está instalado"):
        asyncio.run(transport.send(HttpRequest(method="GET", url="u"), timeout=1.0))


def test_response_json_rejects_invalid_payload() -> None:
    with pytest.raises(TransportError, match="JSON inválida"):
        HttpResponse(status=200, body=b"not-json").json()

    with pytest.raises(TransportError, match="JSON inválida"):
        HttpResponse(status=200, body=b"\xff\xfe").json()
