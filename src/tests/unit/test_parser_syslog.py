"""F3-04: parser syslog RFC 3164/5424."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from forensic_core.ingestion.parsers.syslog import SyslogParser
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.unit


def _ctx() -> ParseContext:
    return ParseContext(case_id=1, batch_id=1, source_type="syslog")


def _events(payload: str, **kwargs: object) -> list[RawEvent]:
    parser = SyslogParser(**kwargs)  # type: ignore[arg-type]
    return list(parser.parse(io.BytesIO(payload.encode("utf-8")), _ctx()))


def test_rfc3164_sshd_failure() -> None:
    line = (
        "<38>Jan 11 05:55:01 web01 sshd[1234]: "
        "Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2"
    )

    events = _events(line, year=2026)

    assert len(events) == 1
    event = events[0]
    assert event.parser == "syslog"
    assert event.source_type == "syslog"
    assert event.host == "web01"
    assert event.ts_raw == "2026-01-11T05:55:01+00:00"
    assert event.user_name == "admin"
    assert event.src_ip == "203.0.113.9"
    assert event.src_port == 51234
    assert event.outcome == "failure"
    assert event.severity == "high"
    assert event.fields["rfc"] == "3164"
    assert event.fields["pri"] == 38
    assert event.fields["facility"] == "auth"
    assert event.fields["severity_code"] == 6
    assert event.fields["app"] == "sshd"
    assert event.fields["procid"] == "1234"


def test_rfc5424_with_structured_data() -> None:
    line = (
        "<165>1 2026-01-01T10:00:00.123Z web01 sshd 4321 ID47 "
        '[exampleSDID@32473 iut="3" eventSource="Application"] '
        "Accepted publickey for root from 10.0.0.5 port 4444 ssh2"
    )

    event = _events(line)[0]

    assert event.fields["rfc"] == "5424"
    assert event.fields["version"] == 1
    assert event.fields["app"] == "sshd"
    assert event.fields["procid"] == "4321"
    assert event.fields["msgid"] == "ID47"
    assert 'exampleSDID@32473 iut="3"' in str(event.fields["structured_data"])
    assert event.ts_raw == "2026-01-01T10:00:00.123Z"
    assert event.host == "web01"
    assert event.src_ip == "10.0.0.5"
    assert event.outcome == "success"
    assert event.fields["severity_code"] == 5


def test_rfc5424_without_structured_data_or_timestamp() -> None:
    line = "<14>1 - host app - - - mensaje suelto"

    event = _events(line)[0]

    assert event.ts_raw is None
    assert event.message == "mensaje suelto"
    assert event.fields["rfc"] == "5424"
    assert "structured_data" not in event.fields


def test_rfc5424_multiple_structured_data_elements() -> None:
    line = '<13>1 2026-01-01T00:00:00Z host app - - [a x="1"][b y="2"] hola'

    event = _events(line)[0]

    assert event.fields["structured_data"] == '[a x="1"][b y="2"]'
    assert event.message == "hola"


def test_rfc3164_without_tag() -> None:
    line = "<13>Jan  1 00:00:00 host mensaje sin app"

    event = _events(line, year=2026)[0]

    assert event.message == "mensaje sin app"
    assert "app" not in event.fields
    assert event.host == "host"


def test_pri_severity_and_facility_mapping() -> None:
    event = _events("<0>Jan  1 00:00:00 host kernel: panic", year=2026)[0]

    assert event.fields["facility"] == "kern"
    assert event.fields["severity_code"] == 0
    assert event.severity == "critical"


def test_invalid_pri_returns_no_event() -> None:
    assert _events("<999>Jan  1 00:00:00 host x: y", year=2026) == []


def test_non_syslog_line_returns_no_event() -> None:
    assert _events("texto plano cualquiera") == []


def test_blank_lines_are_skipped() -> None:
    payload = "\n<13>Jan  1 00:00:00 host app: hola\n\n"

    events = _events(payload, year=2026)

    assert len(events) == 1


@pytest.mark.parametrize(
    ("head", "expected"),
    [
        (b"<13>1 2026-01-01T00:00:00Z h a - - - x", 0.98),
        (b"<13>Jan  1 00:00:00 h a: x", 0.95),
        (b"<13>lo que sea", 0.6),
        (b"sin pri", 0.0),
        (b"\x00\x01", 0.0),
    ],
)
def test_sniff(head: bytes, expected: float) -> None:
    assert SyslogParser().sniff(head, Path("x")) == expected


def test_sniff_reason() -> None:
    parser = SyslogParser()
    parser.sniff(b"<13>1 2026-01-01T00:00:00Z h a - - - x", Path("x"))

    assert "5424" in parser.last_sniff_reason


def test_year_defaults_to_current(tmp_path: Path) -> None:
    events = _events("<13>Jun  1 00:00:00 host app: hola")

    assert events[0].ts_raw is not None
    assert events[0].fields["year_inferred"] is True


def test_invalid_year_is_rejected() -> None:
    with pytest.raises(ValueError):
        SyslogParser(year=1000)


def test_max_lines_limit() -> None:
    payload = "\n".join(f"<13>Jan  1 00:00:0{i} host app: m{i}" for i in range(5))

    events = _events(payload, year=2026, max_lines=2)

    assert len(events) == 2
