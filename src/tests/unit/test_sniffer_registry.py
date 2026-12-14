"""F3-01: sniffing de formato y registry de parsers."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

import pytest
from forensic_core.ingestion.registry import ParserChoice, ParserRegistry, read_head
from forensic_core.ingestion.sniffer import (
    EXTENSION_HINTS,
    FileFormat,
    detect_formats,
    guess_format,
    looks_binary,
)
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.unit


class _FakeParser:
    def __init__(self, name: str, score: float, reason: str = "") -> None:
        self.name = name
        self._score = score
        self.last_sniff_reason = reason

    def sniff(self, head: bytes, path: Path) -> float:
        return self._score

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        for line in stream:
            text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if text:
                yield RawEvent(parser=self.name, message=text, raw=text)


class _BrokenParser(_FakeParser):
    def sniff(self, head: bytes, path: Path) -> float:
        raise RuntimeError("sniffer roto")


def _ctx() -> ParseContext:
    return ParseContext(case_id=1, batch_id=1)


# ── sniffer ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (b"\x1f\x8b\x08\x00", FileFormat.GZIP),
        (b"BZh91AY", FileFormat.BZIP2),
        (b"\xfd7zXZ\x00\x00", FileFormat.XZ),
        (b"PK\x03\x04rest", FileFormat.ZIP),
        (b"\xd4\xc3\xb2\xa1rest", FileFormat.PCAP),
        (b"\xa1\xb2\xc3\xd4rest", FileFormat.PCAP),
        (b"\x0a\x0d\x0d\x0a" + b"\x00" * 20, FileFormat.PCAPNG),
        (b"ElfFile\x00" + b"\x00" * 20, FileFormat.EVTX),
        (b"SQLite format 3\x00", FileFormat.SQLITE),
    ],
)
def test_magic_bytes_are_detected(head: bytes, expected: FileFormat) -> None:
    assert guess_format(head) is expected


def test_tar_is_detected_at_offset_257() -> None:
    head = b"\x00" * 257 + b"ustar" + b"\x00" * 100

    assert guess_format(head) is FileFormat.TAR


def test_extension_hint_applies_without_content() -> None:
    guesses = detect_formats(b"", Path("evidencia.evtx"))

    assert FileFormat.EVTX in {guess.format for guess in guesses}
    assert EXTENSION_HINTS[".evtx"] is FileFormat.EVTX


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("<13>Jan  1 12:00:00 host sshd[1]: hola", FileFormat.SYSLOG),
        ("CEF:0|Vendor|Product|1.0|100|Rule|5|src=10.0.0.1", FileFormat.CEF),
        ("LEEF:1.0|Vendor|Product|1.0|100|src=10.0.0.1", FileFormat.LEEF),
        (
            '127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.0" 200 2326',
            FileFormat.APACHE,
        ),
        ('{"ts": "2026-01-01", "message": "hola"}', FileFormat.JSON),
        ('{"a": 1}\n{"a": 2}\n', FileFormat.NDJSON),
        ("a,b,c\n1,2,3\n4,5,6\n", FileFormat.CSV),
        ('<?xml version="1.0"?><events><event id="1"/></events>', FileFormat.XML),
        ("sudo apt update\ncd /tmp\nls -la\n", FileFormat.BASH_HISTORY),
    ],
)
def test_text_content_heuristics(text: str, expected: FileFormat) -> None:
    guesses = {guess.format for guess in detect_formats(text.encode())}

    assert expected in guesses


def test_w3c_iis_header_is_detected() -> None:
    text = "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time cs-method\n"

    assert guess_format(text.encode()) is FileFormat.IIS


def test_binary_content_is_flagged() -> None:
    assert looks_binary(b"\x00\x01\x02\x03") is True
    assert looks_binary(b"texto normal\n") is False


def test_unknown_empty_head() -> None:
    assert guess_format(b"") is FileFormat.UNKNOWN


def test_detect_formats_is_sorted_by_score() -> None:
    guesses = detect_formats(b'{"a": 1}', Path("eventos.json"))

    assert [guess.score for guess in guesses] == sorted(
        (guess.score for guess in guesses), reverse=True
    )
    assert guesses[0].format in {FileFormat.JSON, FileFormat.NDJSON}


# ── registry ─────────────────────────────────────────────────────────────────


def test_registry_chooses_highest_score() -> None:
    low = _FakeParser("low", 0.2)
    high = _FakeParser("high", 0.9, "mejor coincidencia")
    registry = ParserRegistry([low, high])

    choice = registry.choose(b"data", Path("x.log"))

    assert choice is not None
    assert choice.parser is high
    assert choice.score == 0.9
    assert choice.reason == "mejor coincidencia"


def test_registry_tie_breaks_by_registration_order() -> None:
    first = _FakeParser("first", 0.5)
    second = _FakeParser("second", 0.5)

    choice = ParserRegistry([first, second]).choose(b"data", Path("x"))

    assert choice is not None and choice.parser is first


def test_registry_respects_min_score() -> None:
    registry = ParserRegistry([_FakeParser("low", 0.01)], min_score=0.5)

    assert registry.choose(b"data", Path("x")) is None


def test_registry_ignores_broken_sniffers() -> None:
    registry = ParserRegistry([_BrokenParser("broken", 1.0), _FakeParser("ok", 0.7)])

    choice = registry.choose(b"data", Path("x"))

    assert choice is not None and choice.parser.name == "ok"


def test_registry_rejects_duplicate_and_empty_names() -> None:
    registry = ParserRegistry([_FakeParser("p", 0.5)])

    with pytest.raises(ValueError, match="Ya existe"):
        registry.register(_FakeParser("p", 0.1))
    with pytest.raises(ValueError, match="nombre"):
        registry.register(_FakeParser("   ", 0.1))


def test_registry_unregister_and_len() -> None:
    registry = ParserRegistry([_FakeParser("a", 0.1), _FakeParser("b", 0.1)])

    assert len(registry) == 2
    assert registry.unregister("a") is True
    assert registry.unregister("a") is False
    assert [parser.name for parser in registry.parsers] == ["b"]


def test_registry_parse_file_streams_events(tmp_path: Path) -> None:
    source = tmp_path / "events.log"
    source.write_text("uno\ndos\ntres\n", encoding="utf-8")
    registry = ParserRegistry([_FakeParser("fake", 0.9)])

    events = list(registry.parse_file(source, _ctx()))

    assert [event.message for event in events] == ["uno", "dos", "tres"]


def test_registry_parse_file_without_parser_raises(tmp_path: Path) -> None:
    source = tmp_path / "x"
    source.write_text("x", encoding="utf-8")

    with pytest.raises(LookupError):
        list(ParserRegistry([_FakeParser("no", 0.0)]).parse_file(source, _ctx()))


def test_parse_file_accepts_preselected_choice(tmp_path: Path) -> None:
    source = tmp_path / "events.log"
    source.write_text("uno\n", encoding="utf-8")
    parser = _FakeParser("forced", 0.0)
    registry = ParserRegistry([_FakeParser("other", 1.0)])

    events = list(registry.parse_file(source, _ctx(), choice=ParserChoice(parser, 1.0, "forzado")))

    assert [event.parser for event in events] == ["forced"]


def test_read_head_bounds_reading(tmp_path: Path) -> None:
    source = tmp_path / "big.log"
    source.write_bytes(b"x" * 10_000)

    assert read_head(source, 16) == b"x" * 16
    with pytest.raises(ValueError):
        read_head(source, 0)
