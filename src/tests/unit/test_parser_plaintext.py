"""F3-02: parser de texto plano y logs de línea."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest
from forensic_core.ingestion.parsers.plaintext import PlaintextParser, extract_timestamp_prefix
from forensic_core.ports.parsing import ParseContext

pytestmark = pytest.mark.unit

AUTH_LOG = """\
Jan 11 05:55:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2
Jan 11 05:55:03 web01 sshd[1234]: Accepted password for root from 10.0.0.5 port 4444 ssh2
Jan 11 05:55:04 web01 sshd[1234]: error: maximum authentication attempts exceeded
"""


def _ctx() -> ParseContext:
    return ParseContext(case_id=1, batch_id=2, source_type="plaintext")


def _parse(text: str, **kwargs: object) -> list[object]:
    parser = PlaintextParser(**kwargs)  # type: ignore[arg-type]
    return list(parser.parse(io.BytesIO(text.encode("utf-8")), _ctx()))


def test_sniff_scores_timestamped_text_above_plain() -> None:
    with_ts = PlaintextParser().sniff(b"2026-01-01T10:00:00Z hello\n", Path("a.log"))
    plain = PlaintextParser().sniff(b"just text\n", Path("a.log"))
    binary = PlaintextParser().sniff(b"\x00\x01\x02", Path("a.log"))

    assert with_ts > plain > 0
    assert binary == 0.0

    parser = PlaintextParser()
    parser.sniff(b"2026-01-01T10:00:00Z hello\n", Path("a.log"))
    assert "timestamp" in parser.last_sniff_reason


@pytest.mark.parametrize(
    ("line", "expected_ts", "expected_message"),
    [
        (
            "2026-01-01T10:00:00Z hola",
            "2026-01-01T10:00:00Z",
            "hola",
        ),
        (
            "2026-01-01 10:00:00,123 ERROR boom",
            "2026-01-01 10:00:00,123",
            "ERROR boom",
        ),
        (
            "Jan 11 05:55:01 host sshd: ok",
            "Jan 11 05:55:01",
            "host sshd: ok",
        ),
        (
            "[10/Oct/2000:13:55:36 -0700] GET /",
            "10/Oct/2000:13:55:36 -0700",
            "GET /",
        ),
    ],
)
def test_extract_timestamp_prefix(line: str, expected_ts: str, expected_message: str) -> None:
    ts_raw, message = extract_timestamp_prefix(line)

    assert ts_raw == expected_ts
    assert message == expected_message


def test_extract_timestamp_returns_none_without_prefix() -> None:
    ts_raw, message = extract_timestamp_prefix("  sin fecha")

    assert ts_raw is None
    assert message == "sin fecha"


def test_parse_auth_log_produces_one_event_per_line() -> None:
    events = _parse(AUTH_LOG)

    assert len(events) == 3
    first = events[0]
    assert first.parser == "plaintext"
    assert first.source_type == "plaintext"
    assert first.ts_raw == "Jan 11 05:55:01"
    assert first.message.startswith("web01 sshd[1234]: Failed password")
    assert first.outcome == "failure"
    assert first.severity == "high"
    assert first.fields["line_no"] == 1


def test_successful_login_is_inferred_as_success() -> None:
    events = _parse("2026-01-01T00:00:01Z Accepted password for root\n")

    assert events[0].outcome == "success"


def test_multiline_continuation_is_grouped() -> None:
    text = (
        "2026-01-01T10:00:00Z Traceback (most recent call last):\n"
        '  File "app.py", line 1, in <module>\n'
        "    raise RuntimeError\n"
        "2026-01-01T10:00:05Z next event\n"
    )

    events = _parse(text)

    assert len(events) == 2
    assert events[0].fields["line_count"] == 3
    assert "RuntimeError" in events[0].message
    assert events[1].message == "next event"


def test_multiline_can_be_disabled() -> None:
    text = "2026-01-01T10:00:00Z first\n  indented\n"

    events = _parse(text, multiline=False)

    assert len(events) == 2


def test_lines_without_timestamp_are_kept_with_null_ts() -> None:
    events = _parse("linea suelta sin fecha\n")

    assert len(events) == 1
    assert events[0].ts_raw is None
    assert events[0].fields["no_timestamp"] is True


def test_crlf_and_blank_lines_are_handled() -> None:
    events = _parse("2026-01-01T10:00:00Z uno\r\n\r\n2026-01-01T10:00:01Z dos\r\n")

    assert [event.message for event in events] == ["uno", "dos"]


def test_cp1252_content_is_decoded() -> None:
    parser = PlaintextParser()
    payload = "2026-01-01T10:00:00Z acción denegada\n".encode("cp1252")

    events = list(parser.parse(io.BytesIO(payload), _ctx()))

    assert len(events) == 1
    assert "acción denegada" in events[0].message


def test_long_lines_are_truncated_and_marked() -> None:
    parser = PlaintextParser(max_line_bytes=32)

    events = list(parser.parse(io.BytesIO(b"x" * 100 + b"\nnext\n"), _ctx()))

    assert events[0].fields.get("truncated") is True
    assert len(events[0].message) <= 32


def test_max_lines_limits_output() -> None:
    parser = PlaintextParser(max_lines=2)
    payload = "\n".join(f"2026-01-01T10:00:0{i}Z e{i}" for i in range(5))

    events = list(parser.parse(io.BytesIO(payload.encode()), _ctx()))

    assert len(events) == 2


def test_zero_limits_are_rejected() -> None:
    with pytest.raises(ValueError):
        PlaintextParser(max_line_bytes=0)
    with pytest.raises(ValueError):
        PlaintextParser(max_lines=0)


def test_parse_does_not_close_caller_stream() -> None:
    stream = io.BytesIO(b"2026-01-01T10:00:00Z hola\n")

    list(PlaintextParser().parse(stream, _ctx()))

    assert stream.closed is False
    assert sys.getrefcount(stream) > 0
