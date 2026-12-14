"""F3-03: parsers JSON/NDJSON, CSV y XML."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from defusedxml.common import EntitiesForbidden
from forensic_core.ingestion.parsers.csv import CsvParser
from forensic_core.ingestion.parsers.json import JsonParser
from forensic_core.ingestion.parsers.xml import XmlParser
from forensic_core.ports.parsing import RawEvent

pytestmark = pytest.mark.unit


def _ctx():  # type: ignore[no-untyped-def]
    from forensic_core.ports.parsing import ParseContext

    return ParseContext(case_id=1, batch_id=1)


def _events(parser, payload: bytes | str) -> list[RawEvent]:  # type: ignore[no-untyped-def]
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    return list(parser.parse(io.BytesIO(data), _ctx()))


# ── JSON ─────────────────────────────────────────────────────────────────────


def test_json_ndjson_maps_aliases() -> None:
    payload = (
        '{"@timestamp":"2026-01-01T10:00:00Z","host":"web01","user":{"name":"root"},'
        '"src_ip":"10.0.0.5","dst_port":"22","level":"WARNING","message":"login"}\n'
        '{"timestamp":"2026-01-01T10:00:01Z","msg":"second","result":"failed"}\n'
    )

    events = _events(JsonParser(), payload)

    assert len(events) == 2
    first = events[0]
    assert first.ts_raw == "2026-01-01T10:00:00Z"
    assert first.host == "web01"
    assert first.user_name == "root"
    assert first.src_ip == "10.0.0.5"
    assert first.dst_port == 22
    assert first.severity == "medium"
    assert first.message == "login"
    assert first.fields["host"] == "web01"
    assert events[1].outcome == "failure"


def test_json_array_is_supported() -> None:
    payload = '[{"a": 1, "message": "uno"}, {"a": 2, "message": "dos"}]'

    events = _events(JsonParser(), payload)

    assert [event.message for event in events] == ["uno", "dos"]


def test_json_pretty_printed_document_is_supported() -> None:
    payload = '{\n  "timestamp": "2026-01-01T10:00:00Z",\n  "message": "pretty"\n}\n'

    events = _events(JsonParser(), payload)

    assert len(events) == 1
    assert events[0].message == "pretty"


def test_json_container_key_is_unwrapped() -> None:
    payload = '{"events": [{"message": "a"}, {"message": "b"}]}'

    events = _events(JsonParser(), payload)

    assert [event.message for event in events] == ["a", "b"]


def test_json_invalid_line_is_quarantined_without_aborting() -> None:
    payload = '{"message":"ok"}\n{not json}\n{"message":"after"}\n'

    events = _events(JsonParser(), payload)

    assert [event.parser for event in events] == ["json", "json.invalid", "json"]
    assert events[1].fields["invalid_json"] is True


def test_json_limits_document_size() -> None:
    parser = JsonParser(max_document_bytes=16)
    payload = '{\n "message": "demasiado largo"\n}\n'

    with pytest.raises(ValueError, match="NDJSON"):
        _events(parser, payload)


def test_json_max_records() -> None:
    payload = "\n".join(f'{{"message": "m{i}"}}' for i in range(10))

    events = _events(JsonParser(max_records=3), payload)

    assert len(events) == 3


def test_json_sniff() -> None:
    parser = JsonParser()

    assert parser.sniff(b'{"a": 1}', Path("events.json")) == 0.9
    assert parser.sniff(b'{"a": 1}', Path("events.ndjson")) == 0.95
    assert parser.sniff(b'{"a": 1}', Path("x")) == 0.8
    assert parser.sniff(b"texto", Path("x")) == 0.0


def test_json_numeric_severity_scale() -> None:
    events = _events(JsonParser(), '{"severity": 9, "message": "x"}')

    assert events[0].severity == "critical"


# ── CSV ──────────────────────────────────────────────────────────────────────


def test_csv_maps_header_and_values() -> None:
    payload = (
        "timestamp,host,user,src_ip,severity,message\n"
        "2026-01-01T10:00:00Z,web01,root,10.0.0.5,error,login fallido\n"
        "2026-01-01T10:00:01Z,web01,admin,10.0.0.6,info,login ok\n"
    )

    events = _events(CsvParser(), payload)

    assert len(events) == 2
    assert events[0].ts_raw == "2026-01-01T10:00:00Z"
    assert events[0].host == "web01"
    assert events[0].user_name == "root"
    assert events[0].src_ip == "10.0.0.5"
    assert events[0].severity == "high"
    assert events[0].message == "login fallido"
    assert events[0].fields["message"] == "login fallido"


def test_csv_semicolon_and_quoted_values() -> None:
    payload = 'timestamp;message\n2026-01-01T10:00:00Z;"hola; mundo"\n'

    events = _events(CsvParser(), payload)

    assert len(events) == 1
    assert events[0].message == "hola; mundo"


def test_csv_tsv_extension_and_delimiter() -> None:
    parser = CsvParser()
    payload = "timestamp\tmessage\n2026-01-01T10:00:00Z\thola\n"

    events = _events(parser, payload)

    assert parser.sniff(b"a\tb\n1\t2", Path("x.tsv")) == 0.9
    assert events[0].message == "hola"


def test_csv_max_rows() -> None:
    payload = "message\n" + "\n".join(f"m{i}" for i in range(10))

    events = _events(CsvParser(max_rows=4), payload)

    assert len(events) == 4


def test_csv_ignores_empty_input() -> None:
    assert _events(CsvParser(), "") == []


def test_csv_sniff_requires_consistent_delimiter() -> None:
    parser = CsvParser()

    assert parser.sniff(b"a,b\n1,2", Path("x")) == 0.7
    assert parser.sniff(b"texto sin separador\nlinea", Path("x")) == 0.0


# ── XML ──────────────────────────────────────────────────────────────────────


def test_xml_records_from_root_children() -> None:
    payload = """<?xml version="1.0"?>
<events>
  <event id="1">
    <timestamp>2026-01-01T10:00:00Z</timestamp>
    <host>web01</host>
    <message>uno</message>
  </event>
  <event id="2">
    <timestamp>2026-01-01T10:00:01Z</timestamp>
    <message>dos</message>
  </event>
</events>
"""

    events = _events(XmlParser(), payload)

    assert len(events) == 2
    assert events[0].fields["id"] == "1"
    assert events[0].ts_raw == "2026-01-01T10:00:00Z"
    assert events[0].message == "uno"
    assert events[1].message == "dos"


def test_xml_duplicate_tags_become_list() -> None:
    payload = (
        "<Event><System><EventID>4624</EventID></System>"
        '<Data Name="TargetUserName">root</Data>'
        '<Data Name="IpAddress">10.0.0.5</Data>'
        "<Data>uno</Data><Data>dos</Data></Event>"
    )

    events = _events(XmlParser(), payload)

    assert len(events) == 1
    assert events[0].fields["EventID"] == "4624"
    assert events[0].fields["TargetUserName"] == "root"
    assert events[0].fields["Data"] == ["uno", "dos"]


def test_xml_single_root_record() -> None:
    payload = '<event timestamp="2026-01-01T10:00:00Z" message="solo"/>'

    events = _events(XmlParser(), payload)

    assert len(events) == 1
    assert events[0].message == "solo"


def test_xml_billion_laughs_is_blocked() -> None:
    payload = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<events><event>&lol2;</event></events>
"""

    with pytest.raises(EntitiesForbidden):
        _events(XmlParser(), payload)


def test_xml_max_records() -> None:
    payload = "<events>" + "".join(f"<event><message>{i}</message></event>" for i in range(10))
    payload += "</events>"

    events = _events(XmlParser(max_records=3), payload)

    assert len(events) == 3


def test_xml_sniff() -> None:
    parser = XmlParser()

    assert parser.sniff(b"<?xml version='1.0'?><a/>", Path("x")) == 0.85
    assert parser.sniff(b"<events/>", Path("x")) == 0.5
    assert parser.sniff(b"plain", Path("x.xml")) == 0.9
    assert parser.sniff(b"plain", Path("x")) == 0.0
