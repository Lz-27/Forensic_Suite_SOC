"""F3-05: parsers CEF/LEEF, web (Apache/IIS) y firewall."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from forensic_core.ingestion.parsers.cef import CefParser, LeefParser
from forensic_core.ingestion.parsers.firewall import (
    NetfilterParser,
    PfSenseFilterlogParser,
)
from forensic_core.ingestion.parsers.web import ApacheAccessParser, IisW3cParser
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.unit


def _ctx(source_type: str = "web") -> ParseContext:
    return ParseContext(case_id=1, batch_id=1, source_type=source_type)


def _events(parser, payload: str) -> list[RawEvent]:  # type: ignore[no-untyped-def]
    return list(parser.parse(io.BytesIO(payload.encode("utf-8")), _ctx()))


# ── CEF ──────────────────────────────────────────────────────────────────────

CEF_LINE = (
    "CEF:0|Security|threatmanager|1.0|100|worm successfully stopped|10|"
    "src=10.0.0.1 dst=2.1.2.2 spt=1232 dpt=80 proto=6 suser=root msg=bloqueado"
)


def test_cef_header_and_extensions() -> None:
    event = _events(CefParser(), CEF_LINE)[0]

    assert event.parser == "cef"
    assert event.src_ip == "10.0.0.1"
    assert event.dst_ip == "2.1.2.2"
    assert event.src_port == 1232
    assert event.dst_port == 80
    assert event.protocol == "tcp"
    assert event.user_name == "root"
    assert event.message == "bloqueado"
    assert event.severity == "critical"
    assert event.fields["device_product"] == "threatmanager"
    assert event.fields["signature_id"] == "100"


def test_cef_escaped_pipe_and_equals() -> None:
    line = "CEF:0|V|P|1|1|a \\| b|5|msg=valor\\=con\\=iguales src=1.2.3.4"

    event = _events(CefParser(), line)[0]

    assert event.fields["name"] == "a | b"
    assert event.message == "valor=con=iguales"
    assert event.severity == "medium"


def test_cef_invalid_line_is_skipped() -> None:
    assert _events(CefParser(), "CEF:0|solo|dos") == []


def test_leef_tab_extensions() -> None:
    line = "LEEF:1.0|IBM|QRadar|1.0|100|src=10.0.0.9\tdst=8.8.8.8\tdpt=53\tproto=17"

    event = _events(LeefParser(), line)[0]

    assert event.parser == "leef"
    assert event.src_ip == "10.0.0.9"
    assert event.dst_ip == "8.8.8.8"
    assert event.dst_port == 53
    assert event.protocol == "udp"
    assert event.fields["leef_version"] == "1.0"


def test_leef_custom_delimiter() -> None:
    line = "LEEF:1.0|V|P|1|evt|^src=1.1.1.1^user=bob"

    event = _events(LeefParser(), line)[0]

    assert event.src_ip == "1.1.1.1"
    assert event.user_name == "bob"


def test_cef_leef_sniff() -> None:
    assert CefParser().sniff(CEF_LINE.encode(), Path("x")) == 0.97
    assert LeefParser().sniff(b"LEEF:1.0|a|b", Path("x")) == 0.97
    assert CefParser().sniff(b"otra cosa", Path("x")) == 0.0
    assert LeefParser().sniff(b"\x00\x01", Path("x")) == 0.0


# ── Apache / Nginx ───────────────────────────────────────────────────────────

APACHE_LINE = (
    '10.0.0.5 - frank [10/Oct/2025:13:55:36 -0700] "GET /admin HTTP/1.1" 404 2326 '
    '"-" "Mozilla/5.0 (X11; Linux x86_64)"'
)


def test_apache_combined_log_mapping() -> None:
    event = _events(ApacheAccessParser(), APACHE_LINE)[0]

    assert event.parser == "apache"
    assert event.source_type == "apache"
    assert event.src_ip == "10.0.0.5"
    assert event.user_name == "frank"
    assert event.ts_raw == "10/Oct/2025:13:55:36 -0700"
    assert event.fields["method"] == "GET"
    assert event.fields["path"] == "/admin"
    assert event.fields["status"] == 404
    assert event.outcome == "failure"
    assert event.fields["user_agent"].startswith("Mozilla/5.0")


def test_apache_common_without_referer() -> None:
    line = '1.2.3.4 - - [10/Oct/2025:13:55:36 +0000] "POST /login HTTP/1.1" 200 512'

    event = _events(ApacheAccessParser(), line)[0]

    assert event.user_name is None
    assert event.outcome == "success"
    assert event.fields["method"] == "POST"


def test_apache_skips_malformed_lines() -> None:
    assert _events(ApacheAccessParser(), "linea cualquiera sin formato") == []


def test_apache_sniff() -> None:
    parser = ApacheAccessParser()

    assert parser.sniff(APACHE_LINE.encode(), Path("access.log")) == 0.92
    assert parser.sniff(b"texto", Path("x")) == 0.0


# ── IIS W3C ──────────────────────────────────────────────────────────────────

IIS_LOG = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Version: 1.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
    "c-ip cs(User-Agent) sc-status sc-substatus\n"
    "2025-10-10 13:55:36 10.0.0.9 GET /login.aspx - 443 - 10.0.0.50 "
    "Mozilla/5.0 200 0\n"
    '2025-10-10 13:55:37 10.0.0.9 POST /login.aspx - 443 bob 10.0.0.51 "-" 401 1\n'
)


def test_iis_w3c_records() -> None:
    events = _events(IisW3cParser(), IIS_LOG)

    assert len(events) == 2
    first, second = events
    assert first.ts_raw == "2025-10-10T13:55:36Z"
    assert first.src_ip == "10.0.0.50"
    assert first.fields["cs-method"] == "GET"
    assert first.outcome == "success"
    assert second.user_name == "bob"
    assert second.outcome == "failure"


def test_iis_requires_fields_header() -> None:
    payload = "2025-10-10 13:55:36 10.0.0.9 GET / - 443 - 1.2.3.4 - 200 0\n"

    assert _events(IisW3cParser(), payload) == []


def test_iis_sniff() -> None:
    parser = IisW3cParser()

    assert parser.sniff(IIS_LOG.encode(), Path("x.log")) == 0.95
    assert parser.sniff(b"#Fields: date time\n", Path("x")) == 0.9
    assert parser.sniff(b"texto", Path("x")) == 0.0


# ── Firewall ─────────────────────────────────────────────────────────────────

NETFILTER_LINE = (
    "IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=10.0.0.5 DST=10.0.0.9 "
    "LEN=60 TOS=0x00 PROTO=TCP SPT=51234 DPT=22 WINDOW=65535 SYN"
)
PFSENSE_LINE = (
    "5,1000000103,em0,match,block,in,4,0x0,,64,12345,0,none,6,tcp,60,192.168.1.10,8.8.8.8,51234,53"
)


def test_netfilter_mapping() -> None:
    event = _events(NetfilterParser(), NETFILTER_LINE)[0]

    assert event.parser == "firewall.netfilter"
    assert event.src_ip == "10.0.0.5"
    assert event.dst_ip == "10.0.0.9"
    assert event.src_port == 51234
    assert event.dst_port == 22
    assert event.protocol == "tcp"
    assert event.severity == "info"


def test_netfilter_drop_marks_failure() -> None:
    line = "SRC=1.1.1.1 DST=2.2.2.2 PROTO=UDP SPT=53 DPT=53 DROP=1"

    event = _events(NetfilterParser(), line)[0]

    assert event.outcome == "failure"
    assert event.severity == "medium"


def test_netfilter_ignores_unrelated_lines() -> None:
    assert _events(NetfilterParser(), "hola que tal") == []


def test_pfsense_filterlog_mapping() -> None:
    event = _events(PfSenseFilterlogParser(), PFSENSE_LINE)[0]

    assert event.parser == "firewall.pfsense"
    assert event.src_ip == "192.168.1.10"
    assert event.dst_ip == "8.8.8.8"
    assert event.src_port == 51234
    assert event.dst_port == 53
    assert event.protocol == "tcp"
    assert event.outcome == "failure"
    assert event.fields["action"] == "block"


def test_pfsense_rejects_other_csv() -> None:
    assert _events(PfSenseFilterlogParser(), "a,b,c\n1,2,3\n") == []


def test_firewall_sniff() -> None:
    netfilter = NetfilterParser()
    pfsense = PfSenseFilterlogParser()

    assert netfilter.sniff(NETFILTER_LINE.encode(), Path("kern.log")) == 0.88
    assert netfilter.sniff(b"texto normal", Path("x")) == 0.0
    assert pfsense.sniff(PFSENSE_LINE.encode(), Path("filter.log")) == 0.9
    assert pfsense.sniff(b"1,2,3", Path("x")) == 0.0
