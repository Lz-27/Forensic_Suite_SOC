"""F3-08: parser PCAP/PCAPNG con dpkt."""

from __future__ import annotations

import io
import socket
from collections.abc import Iterator
from pathlib import Path

import dpkt
import pytest
from forensic_core.ingestion.parsers.pcap import PcapError, PcapParser
from forensic_core.ports.parsing import ParseContext, RawEvent

pytestmark = pytest.mark.unit

_SRC_MAC = bytes.fromhex("001122334455")
_DST_MAC = bytes.fromhex("66778899aabb")


def _ctx() -> ParseContext:
    return ParseContext(case_id=1, batch_id=1, source_type="network")


def _events(payload: bytes, **kwargs: object) -> list[RawEvent]:
    parser = PcapParser(**kwargs)  # type: ignore[arg-type]
    return list(parser.parse(io.BytesIO(payload), _ctx()))


def _ethernet(payload: bytes, *, ethertype: int, src: str, dst: str) -> bytes:
    return bytes(
        dpkt.ethernet.Ethernet(
            src=_SRC_MAC,
            dst=_DST_MAC,
            type=ethertype,
            data=payload,
        )
    )


def _ip_packet(
    *,
    src: str = "10.0.0.5",
    dst: str = "10.0.0.9",
    proto: int = dpkt.ip.IP_PROTO_TCP,
    transport: bytes = b"",
) -> bytes:
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src),
        dst=socket.inet_aton(dst),
        p=proto,
        ttl=64,
        data=transport,
    )
    ip.len = len(ip)
    return _ethernet(bytes(ip), ethertype=dpkt.ethernet.ETH_TYPE_IP, src=src, dst=dst)


def _tcp(src_port: int, dst_port: int, flags: int, data: bytes = b"") -> bytes:
    tcp = dpkt.tcp.TCP(sport=src_port, dport=dst_port, flags=flags, data=data)
    return _ip_packet(transport=bytes(tcp))


def _pcap(frames: Iterator[tuple[int, bytes]]) -> bytes:
    buffer = io.BytesIO()
    writer = dpkt.pcap.Writer(buffer)
    for index, frame in enumerate(frames):
        writer.writepkt(frame, ts=1767261600 + index)
    return buffer.getvalue()


def _pcapng(frames: Iterator[tuple[int, bytes]]) -> bytes:
    buffer = io.BytesIO()
    writer = dpkt.pcapng.Writer(buffer)
    for index, frame in enumerate(frames):
        writer.writepkt(frame, ts=1767261600 + index)
    return buffer.getvalue()


def test_tcp_packet_fields() -> None:
    payload = _pcap(iter([_tcp(51234, 80, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, b"GET / HTTP/1.0")]))

    events = _events(payload)

    assert len(events) == 1
    event = events[0]
    assert event.parser == "pcap"
    assert event.source_type == "network"
    assert event.src_ip == "10.0.0.5"
    assert event.dst_ip == "10.0.0.9"
    assert event.src_port == 51234
    assert event.dst_port == 80
    assert event.protocol == "tcp"
    assert "SYN" in str(event.fields["tcp_flags"])
    assert event.ts_raw.startswith("2026-01-01T10:00:00")
    assert event.message.startswith("TCP 10.0.0.5:51234 -> 10.0.0.9:80")


def test_tcp_rst_is_failure() -> None:
    payload = _pcap(iter([_tcp(1234, 22, dpkt.tcp.TH_RST)]))

    event = _events(payload)[0]

    assert event.outcome == "failure"


def test_udp_dns_query() -> None:
    question = dpkt.dns.DNS.Q(name="example.com", type=dpkt.dns.DNS_A)
    dns = dpkt.dns.DNS(id=0x1234, qr=dpkt.dns.DNS_Q, qd=[question])
    udp = dpkt.udp.UDP(sport=5353, dport=53, data=bytes(dns))
    udp.ulen = len(udp)
    payload = _pcap(iter([_ip_packet(proto=dpkt.ip.IP_PROTO_UDP, transport=bytes(udp))]))

    event = _events(payload)[0]

    assert event.protocol == "udp"
    assert event.dst_port == 53
    assert event.fields["dns_qr"] == "query"
    assert event.fields["dns_questions"] == ["example.com"]


def test_icmp_packet() -> None:
    icmp = dpkt.icmp.ICMP(type=8, code=0, data=b"ping")
    payload = _pcap(iter([_ip_packet(proto=dpkt.ip.IP_PROTO_ICMP, transport=bytes(icmp))]))

    event = _events(payload)[0]

    assert event.protocol == "icmp"
    assert "echo-request" in event.message


def test_arp_packet() -> None:
    arp = dpkt.arp.ARP(
        op=dpkt.arp.ARP_OP_REQUEST,
        sha=_SRC_MAC,
        spa=socket.inet_aton("10.0.0.5"),
        tha=b"\x00" * 6,
        tpa=socket.inet_aton("10.0.0.1"),
    )
    frame = _ethernet(
        bytes(arp), ethertype=dpkt.ethernet.ETH_TYPE_ARP, src="10.0.0.5", dst="10.0.0.1"
    )
    payload = _pcap(iter([frame]))

    event = _events(payload)[0]

    assert event.protocol == "arp"
    assert event.src_ip == "10.0.0.5"
    assert event.dst_ip == "10.0.0.1"
    assert "request" in event.message


def test_pcapng_is_supported() -> None:
    payload = _pcapng(iter([_tcp(1000, 443, dpkt.tcp.TH_SYN)]))

    event = _events(payload)[0]

    assert event.dst_port == 443


def test_max_packets_limit() -> None:
    payload = _pcap(iter([_tcp(1000 + index, 80, dpkt.tcp.TH_SYN) for index in range(5)]))

    events = _events(payload, max_packets=2)

    assert len(events) == 2


def test_invalid_pcap_raises() -> None:
    with pytest.raises(PcapError):
        _events(b"\xd4\xc3\xb2\xa1 datos corruptos")


def test_snoop_is_rejected() -> None:
    with pytest.raises(PcapError, match="snoop"):
        _events(b"snoop\x00\x00\x00resto")


def test_limits_validation() -> None:
    with pytest.raises(ValueError):
        PcapParser(max_packets=0)


@pytest.mark.parametrize(
    ("head", "suffix", "expected"),
    [
        (b"\xd4\xc3\xb2\xa1", ".pcap", 0.99),
        (b"\x0a\x0d\x0d\x0a", ".pcapng", 0.99),
        (b"snoop\x00\x00\x00", ".snoop", 0.9),
        (b"otros", ".pcap", 0.85),
        (b"otros", ".txt", 0.0),
    ],
)
def test_sniff(head: bytes, suffix: str, expected: float) -> None:
    assert PcapParser().sniff(head, Path("captura" + suffix)) == expected
