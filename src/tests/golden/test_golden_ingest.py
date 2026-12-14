"""F3-11: corpus dorado de ingesta y conformidad de los parsers.

Cada fixture de ``tests/golden/ingest`` representa un formato soportado. Las
pruebas verifican la selección de parser, los campos canónicos de los eventos
crudos y que la normalización de dominio no descarte ningún valor.
"""

from __future__ import annotations

import io
import socket
import zipfile
from pathlib import Path

import dpkt
import pytest
from forensic_core.application.progress import ProgressReporter
from forensic_core.domain.common import SourceType
from forensic_core.ingestion.normalizer import EventNormalizer
from forensic_core.ingestion.pipeline import IngestionPipeline
from forensic_core.observability.events import EventBus
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.e2e

GOLDEN = Path(__file__).parent / "ingest"

CASES: tuple[tuple[str, str, int], ...] = (
    ("auth.log", "syslog", 2),
    ("apache_access.log", "apache", 2),
    ("events.ndjson", "json", 2),
    ("events.csv", "csv", 2),
    ("events.xml", "xml", 2),
    ("cef.log", "cef", 1),
    ("iis.log", "iis", 2),
    ("ConsoleHost_history.txt", "powershell_history", 2),
    (".bash_history", "bash_history", 2),
    ("filterlog.csv", "firewall.pfsense", 2),
    ("netfilter.log", "firewall.netfilter", 2),
)


def _ctx(path: Path | None = None) -> ParseContext:
    return ParseContext(case_id=1, batch_id=1, path=path, source_type="unknown")


def _ingest(name: str) -> list[RawEvent]:
    path = GOLDEN / name
    return [raw for _, raw in IngestionPipeline().iter_events([path], _ctx(path))]


@pytest.mark.parametrize(("name", "parser", "count"), CASES)
def test_golden_selects_parser_and_count(name: str, parser: str, count: int) -> None:
    events = _ingest(name)

    assert len(events) == count
    assert {event.parser for event in events} == {parser}


def test_golden_syslog_fields() -> None:
    first, second = _ingest("auth.log")

    assert first.ts_raw == "2026-01-11T05:55:01Z"
    assert first.host == "web01"
    assert first.user_name == "admin"
    assert first.src_ip == "203.0.113.9"
    assert first.src_port == 51234
    assert first.outcome == "failure"
    assert first.severity == "high"
    assert second.outcome == "success"


def test_golden_apache_fields() -> None:
    first, second = _ingest("apache_access.log")

    assert first.ts_raw == "10/Oct/2025:13:55:36 -0700"
    assert first.user_name == "frank"
    assert first.fields["status"] == 404
    assert first.outcome == "failure"
    assert second.outcome == "success"
    assert second.fields["method"] == "POST"


def test_golden_json_fields() -> None:
    first, second = _ingest("events.ndjson")

    assert first.ts_raw == "2026-01-01T10:00:00Z"
    assert first.host == "web01"
    assert first.user_name == "root"
    assert first.src_ip == "10.0.0.5"
    assert first.dst_port == 22
    assert first.severity == "medium"
    assert second.severity == "critical"
    assert second.outcome == "failure"


def test_golden_csv_fields() -> None:
    first, _ = _ingest("events.csv")

    assert first.host == "web01"
    assert first.user_name == "root"
    assert first.src_ip == "10.0.0.5"
    assert first.dst_port == 22
    assert first.severity == "high"


def test_golden_xml_fields() -> None:
    first, second = _ingest("events.xml")

    assert first.fields["id"] == "1"
    assert first.host == "web01"
    assert first.message == "uno"
    assert second.message == "dos"


def test_golden_cef_fields() -> None:
    event = _ingest("cef.log")[0]

    assert event.src_ip == "10.0.0.1"
    assert event.dst_ip == "2.1.2.2"
    assert event.src_port == 1232
    assert event.dst_port == 80
    assert event.protocol == "tcp"
    assert event.user_name == "root"
    assert event.severity == "critical"


def test_golden_iis_fields() -> None:
    first, second = _ingest("iis.log")

    assert first.ts_raw == "2025-10-10T13:55:36Z"
    assert first.src_ip == "10.0.0.50"
    assert first.outcome == "success"
    assert second.user_name == "bob"
    assert second.outcome == "failure"


def test_golden_shell_history_fields() -> None:
    powershell = _ingest("ConsoleHost_history.txt")
    bash = _ingest(".bash_history")

    assert powershell[1].severity == "high"
    assert powershell[1].fields["suspicious"] is True
    assert bash[0].ts_raw == "2026-01-01T10:00:00+00:00"
    assert bash[1].severity == "high"


def test_golden_firewall_fields() -> None:
    pfsense = _ingest("filterlog.csv")
    netfilter = _ingest("netfilter.log")

    assert pfsense[0].outcome == "failure"
    assert pfsense[0].src_ip == "192.168.1.10"
    assert pfsense[0].dst_port == 53
    assert pfsense[1].outcome == "success"
    assert netfilter[0].outcome == "failure"
    assert netfilter[0].protocol == "tcp"
    assert netfilter[1].protocol == "udp"


@pytest.mark.parametrize(("name", "parser", "count"), CASES)
def test_golden_normalization_is_clean(name: str, parser: str, count: int) -> None:
    normalizer = EventNormalizer()
    ctx = _ctx(GOLDEN / name)

    normalized = []
    for raw in _ingest(name):
        result = normalizer.normalize(raw, ctx)
        assert result.success, f"{name}: {result.error}"
        event = result.unwrap()
        assert event.parser == parser
        assert not any(key.startswith("invalid_") for key in event.fields), event.fields
        normalized.append(event)

    assert len(normalized) == count


def test_golden_source_types_match_domain() -> None:
    expected = {
        "auth.log": SourceType.SYSLOG,
        "apache_access.log": SourceType.APACHE,
        "events.ndjson": SourceType.JSON,
        "events.csv": SourceType.CSV,
        "events.xml": SourceType.XML,
        "cef.log": SourceType.CEF,
        "iis.log": SourceType.IIS,
        "ConsoleHost_history.txt": SourceType.OS_ARTIFACT,
        ".bash_history": SourceType.OS_ARTIFACT,
        "filterlog.csv": SourceType.FIREWALL,
        "netfilter.log": SourceType.FIREWALL,
    }
    normalizer = EventNormalizer()

    for name, source_type in expected.items():
        raw = _ingest(name)[0]
        result = normalizer.normalize(raw, _ctx(GOLDEN / name))
        assert result.success
        assert result.unwrap().source_type is source_type


def test_golden_archive_keeps_member_metadata(tmp_path: Path) -> None:
    archive = tmp_path / "evidencia.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
        handle.write(GOLDEN / "events.ndjson", "events.ndjson")
        handle.write(GOLDEN / "auth.log", "logs/auth.log")

    events = [raw for _, raw in IngestionPipeline().iter_events([archive], _ctx(archive))]

    assert len(events) == 4
    assert {raw.fields["archive_member"] for raw in events} == {
        "events.ndjson",
        "logs/auth.log",
    }
    assert {raw.parser for raw in events} == {"json", "syslog"}


def test_golden_pipeline_run_reports_and_progress(tmp_path: Path) -> None:
    archive = tmp_path / "evidencia.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
        for name, _, _ in CASES:
            handle.write(GOLDEN / name, name)

    reporter = ProgressReporter(EventBus(), operation="golden")

    report = IngestionPipeline().run([archive], _ctx(archive), progress=reporter)

    assert report.files_seen == 1
    assert report.files_parsed == 1
    assert report.files_quarantined == 0
    assert report.events == sum(count for _, _, count in CASES)
    assert reporter.current == 1


def test_golden_pcap_is_recognized(tmp_path: Path) -> None:
    frame = bytes(
        dpkt.ethernet.Ethernet(
            src=bytes.fromhex("001122334455"),
            dst=bytes.fromhex("66778899aabb"),
            type=dpkt.ethernet.ETH_TYPE_IP,
            data=bytes(
                dpkt.ip.IP(
                    src=socket.inet_aton("10.0.0.5"),
                    dst=socket.inet_aton("10.0.0.9"),
                    p=dpkt.ip.IP_PROTO_TCP,
                    ttl=64,
                    data=bytes(dpkt.tcp.TCP(sport=51234, dport=80, flags=dpkt.tcp.TH_SYN)),
                )
            ),
        )
    )
    buffer = io.BytesIO()
    dpkt.pcap.Writer(buffer).writepkt(frame, ts=1767261600)
    path = tmp_path / "captura.pcap"
    path.write_bytes(buffer.getvalue())

    events = [raw for _, raw in IngestionPipeline().iter_events([path], _ctx(path))]

    assert len(events) == 1
    assert events[0].parser == "pcap"
    assert events[0].dst_port == 80
