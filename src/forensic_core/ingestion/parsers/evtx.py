"""Parser de registros de eventos de Windows (EVTX) (F3-07).

``python-evtx`` trabaja sobre rutas (usa ``mmap``), por lo que el stream de
entrada se materializa en un fichero temporal acotado cuando no expone una ruta
real. Cada registro se renderiza a XML y se convierte en ``RawEvent`` con los
campos del sistema (``System``) y los datos del evento (``EventData``/``UserData``).
"""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO, Final

from defusedxml import ElementTree as DefusedET

from forensic_core.ingestion.parsers._fields import infer_outcome
from forensic_core.ports.parsing import ParseContext, RawEvent

try:  # pragma: no cover - dependencia opcional
    from Evtx.Evtx import Evtx as _EvtxModule
except ImportError:  # pragma: no cover
    _EvtxModule = None

_Evtx: Any = _EvtxModule

__all__ = ["EvtxError", "EvtxParser", "event_from_evtx_xml"]

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_MAGIC = b"ElfFile\x00"
_COPY_CHUNK = 1024 * 1024
_DEFAULT_MAX_RECORDS = 1_000_000
_DEFAULT_MAX_BYTES = 1024 * 1024 * 1024
_LEVEL_SEVERITY: Final[dict[str, str]] = {
    "0": "info",
    "1": "critical",
    "2": "high",
    "3": "medium",
    "4": "info",
    "5": "info",
}
_USER_KEYS: Final[tuple[str, ...]] = (
    "TargetUserName",
    "SubjectUserName",
    "UserName",
    "AccountName",
)
_ADDRESS_KEYS: Final[tuple[str, ...]] = ("IpAddress", "Address", "SourceIp", "ClientAddress")
_OUTCOME_BY_EVENT_ID: Final[dict[str, str]] = {
    "4624": "success",
    "4625": "failure",
    "4648": "success",
    "4672": "success",
    "4720": "success",
    "4722": "success",
    "4725": "success",
    "4740": "failure",
    "4768": "success",
    "4769": "success",
    "4771": "failure",
}
_SUCCESS_STATUS: Final[frozenset[str]] = frozenset({"0x0", "0", "0x00000000", "%%0"})
_MESSAGE_LIMIT = 4096


class EvtxError(RuntimeError):
    """Error al leer o interpretar un archivo EVTX."""


class EvtxParser:
    """Parser de archivos ``.evtx`` basado en ``python-evtx``."""

    name = "evtx"

    def __init__(
        self,
        *,
        source_type: str = "windows_event",
        max_records: int = _DEFAULT_MAX_RECORDS,
        max_bytes: int = _DEFAULT_MAX_BYTES,
    ) -> None:
        if max_records < 1:
            raise ValueError("max_records debe ser >= 1.")
        if max_bytes < 1:
            raise ValueError("max_bytes debe ser >= 1.")
        self.source_type = source_type
        self.max_records = max_records
        self.max_bytes = max_bytes
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if head.startswith(_MAGIC):
            self.last_sniff_reason = "magic ElfFile"
            return 0.99
        if path.suffix.lower() == ".evtx":
            self.last_sniff_reason = "extensión .evtx"
            return 0.9
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        if _Evtx is None:  # pragma: no cover - requiere dependencia opcional
            raise EvtxError("python-evtx no está instalado; instale el extra 'ingest'.")
        path, cleanup = self._materialize(stream)
        try:
            with _Evtx(str(path)) as evtx:
                for index, record in enumerate(evtx.records()):
                    if index >= self.max_records:
                        return
                    yield self._record(record, ctx)
        except EvtxError:
            raise
        except Exception as exc:  # python-evtx lanza excepciones variadas
            raise EvtxError(f"EVTX inválido o corrupto: {exc}") from exc
        finally:
            cleanup()

    def _record(self, record: Any, ctx: ParseContext) -> RawEvent:
        try:
            xml = record.xml()
        except Exception as exc:  # pragma: no cover - registro corrupto
            raise EvtxError(f"Registro EVTX ilegible: {exc}") from exc
        return event_from_evtx_xml(xml, source_type=self.source_type)

    def _materialize(self, stream: BinaryIO) -> tuple[Path, Any]:
        existing = getattr(stream, "name", None)
        if isinstance(existing, str) and Path(existing).is_file():
            return Path(existing), lambda: None

        handle = tempfile.NamedTemporaryFile(  # noqa: SIM115
            suffix=".evtx", delete=False
        )
        path = Path(handle.name)
        written = 0
        try:
            with handle:
                while chunk := stream.read(_COPY_CHUNK):
                    written += len(chunk)
                    if written > self.max_bytes:
                        raise EvtxError(
                            f"EVTX mayor de {self.max_bytes} bytes; límite configurado."
                        )
                    handle.write(chunk)
        except BaseException:
            path.unlink(missing_ok=True)
            raise

        def cleanup() -> None:
            path.unlink(missing_ok=True)

        return path, cleanup


def event_from_evtx_xml(xml: str, *, source_type: str = "windows_event") -> RawEvent:
    """Convierte un registro EVTX renderizado a XML en ``RawEvent``."""

    try:
        root = DefusedET.fromstring(xml)
    except Exception as exc:
        raise EvtxError(f"XML de registro EVTX inválido: {exc}") from exc

    system = root.find(f"{_NS}System")
    data = _collect_event_data(root)
    event_id = _text(system.find(f"{_NS}EventID")) if system is not None else None
    level = _text(system.find(f"{_NS}Level")) if system is not None else None
    channel = _text(system.find(f"{_NS}Channel")) if system is not None else None
    computer = _text(system.find(f"{_NS}Computer")) if system is not None else None
    provider_element = system.find(f"{_NS}Provider") if system is not None else None
    provider = provider_element.get("Name") if provider_element is not None else None
    record_id = _text(system.find(f"{_NS}EventRecordID")) if system is not None else None
    time_element = system.find(f"{_NS}TimeCreated") if system is not None else None
    ts_raw = time_element.get("SystemTime") if time_element is not None else None

    message = _message(event_id, channel, data)
    user_name = _first(data, _USER_KEYS)
    address = _first(data, _ADDRESS_KEYS)
    fields: dict[str, Any] = {
        "event_id": event_id,
        "channel": channel,
        "provider": provider,
        "record_id": record_id,
        "level": level,
        "event_data": data,
    }
    if provider is not None:
        fields["provider_name"] = provider
    return RawEvent(
        parser="evtx",
        message=message,
        raw=xml,
        source_type=source_type,
        ts_raw=ts_raw,
        host=computer,
        user_name=user_name,
        src_ip=address,
        outcome=_outcome(event_id, data, message),
        severity=_LEVEL_SEVERITY.get((level or "").strip(), "info"),
        fields=fields,
    )


def _collect_event_data(root: Any) -> dict[str, str]:
    data: dict[str, str] = {}
    container = root.find(f"{_NS}EventData")
    if container is not None:
        for index, element in enumerate(container):
            name = element.get("Name")
            value = _text(element)
            if value is None:
                continue
            data[name or f"param{index + 1}"] = value
    user_data = root.find(f"{_NS}UserData")
    if user_data is not None:
        for index, element in enumerate(user_data.iter()):
            if element is user_data or len(element) > 0:
                continue
            value = _text(element)
            if value is None:
                continue
            name = _local_name(str(element.tag)) or f"userdata{index}"
            data.setdefault(name, value)
    return data


def _message(event_id: str | None, channel: str | None, data: dict[str, str]) -> str:
    prefix_parts = [part for part in (channel, f"EventID={event_id}" if event_id else None) if part]
    prefix = " ".join(prefix_parts)
    details = " | ".join(f"{key}={value}" for key, value in data.items())
    message = f"{prefix}: {details}" if prefix and details else (prefix or details or "evento")
    if len(message) > _MESSAGE_LIMIT:
        return message[:_MESSAGE_LIMIT] + "…"
    return message


def _text(element: Any | None) -> str | None:
    if element is None or element.text is None:
        return None
    value = element.text.strip()
    return value or None


def _first(data: dict[str, str], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = data.get(key)
        if value:
            return value
    return None


def _outcome(event_id: str | None, data: dict[str, str], message: str) -> str | None:
    if event_id in _OUTCOME_BY_EVENT_ID:
        return _OUTCOME_BY_EVENT_ID[event_id]
    status = data.get("Status") or data.get("Result")
    if status is not None:
        return "success" if status.casefold() in _SUCCESS_STATUS else "failure"
    return infer_outcome(message)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag
