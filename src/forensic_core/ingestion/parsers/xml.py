"""Parser XML endurecido con ``defusedxml`` (F3-03).

Se usa ``iterparse`` para procesar un registro cada vez y se vacía el árbol tras
cada hijo para mantener la memoria acotada. ``defusedxml`` bloquea entidades
externas y ataques de expansión (billion laughs).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO, Final

from defusedxml import ElementTree as DefusedET

from forensic_core.ingestion.parsers._fields import event_from_mapping
from forensic_core.ingestion.parsers._textio import DEFAULT_MAX_LINES
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["XmlParser"]

_RECORD_TAGS: Final[tuple[str, ...]] = ("event", "record", "entry", "item", "log")


class XmlParser:
    """Parser de XML orientado a registros (un hijo del nodo raíz por evento)."""

    name = "xml"

    def __init__(
        self,
        *,
        source_type: str = "xml",
        max_records: int = DEFAULT_MAX_LINES,
    ) -> None:
        if max_records < 1:
            raise ValueError("max_records debe ser >= 1.")
        self.source_type = source_type
        self.max_records = max_records
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if path.suffix.lower() == ".xml":
            self.last_sniff_reason = "extensión .xml"
            return 0.9
        text = head.lstrip(b"\xef\xbb\xbf\x00 \t\r\n").lower()
        if text.startswith(b"<?xml"):
            self.last_sniff_reason = "declaración XML"
            return 0.85
        if text.startswith(b"<") and b">" in text[:512]:
            self.last_sniff_reason = "contenido con etiquetas"
            return 0.5
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        emitted = 0
        depth = 0
        root: Any = None
        root_is_record = False

        for event, element in DefusedET.iterparse(stream, events=("start", "end")):
            if event == "start":
                if depth == 0:
                    root = element
                    root_is_record = _strip_namespace(str(element.tag)).casefold() in _RECORD_TAGS
                depth += 1
                continue

            depth -= 1
            if depth == 0:
                if root_is_record and emitted < self.max_records:
                    yield self._record(element)
                return
            if depth != 1 or root_is_record:
                continue
            if emitted >= self.max_records:
                return
            emitted += 1
            yield self._record(element)
            if root is not None:
                root.clear()

    def _record(self, element: Any) -> RawEvent:
        raw = DefusedET.tostring(element, encoding="unicode")
        data = _element_to_mapping(element)
        return event_from_mapping(
            data,
            parser=self.name,
            source_type=self.source_type,
            raw=raw,
            fallback_message=raw,
        )


def _element_to_mapping(element: Any) -> dict[str, Any]:
    data: dict[str, Any] = {_strip_namespace(key): value for key, value in element.attrib.items()}
    for child in element.iter():
        if child is element or len(child) > 0:
            continue
        key = child.attrib.get("Name") or _strip_namespace(str(child.tag))
        value = (child.text or "").strip()
        if not key or value == "":
            continue
        if key in data:
            current = data[key]
            if isinstance(current, list):
                current.append(value)
            else:
                data[key] = [current, value]
        else:
            data[key] = value
    return data


def _strip_namespace(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag
