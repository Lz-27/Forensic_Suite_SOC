"""Parser de capturas de red PCAP/PCAPNG (F3-08).

Usa ``dpkt`` para leer paquetes en streaming (sin cargar la captura completa) y
extrae metadatos L3/L4: IPs, puertos, protocolo, flags TCP, ICMP y DNS. El
contenido binario no se copia al ``raw``; se resume en texto para que el motor de
detección no procese bytes arbitrarios.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Final

from forensic_core.ports.parsing import ParseContext, RawEvent

try:  # pragma: no cover - dependencia opcional
    import dpkt as _dpkt_module
except ImportError:  # pragma: no cover
    _dpkt_module = None

_DPKT: Any = _dpkt_module

__all__ = ["PcapError", "PcapParser"]

_PCAP_MAGICS: Final[tuple[bytes, ...]] = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
)
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_SNOOP_MAGIC = b"snoop\x00\x00\x00"
_DEFAULT_MAX_PACKETS = 1_000_000
_TCP_FLAGS: Final[tuple[tuple[int, str], ...]] = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)
_ICMP_TYPES: Final[dict[int, str]] = {
    0: "echo-reply",
    3: "destination-unreachable",
    5: "redirect",
    8: "echo-request",
    11: "time-exceeded",
}
_PAYLOAD_PREVIEW = 48


class PcapError(RuntimeError):
    """Error al leer o interpretar una captura PCAP."""


class PcapParser:
    """Parser de capturas ``.pcap`` y ``.pcapng`` con metadatos de flujo."""

    name = "pcap"

    def __init__(
        self,
        *,
        source_type: str = "network",
        max_packets: int = _DEFAULT_MAX_PACKETS,
    ) -> None:
        if max_packets < 1:
            raise ValueError("max_packets debe ser >= 1.")
        self.source_type = source_type
        self.max_packets = max_packets
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if head.startswith(_PCAPNG_MAGIC):
            self.last_sniff_reason = "magic PCAPNG"
            return 0.99
        if head.startswith(_PCAP_MAGICS):
            self.last_sniff_reason = "magic PCAP"
            return 0.99
        if head.startswith(_SNOOP_MAGIC):
            self.last_sniff_reason = "magic snoop"
            return 0.9
        if path.suffix.lower() in {".pcap", ".pcapng", ".cap"}:
            self.last_sniff_reason = f"extensión {path.suffix.lower()}"
            return 0.85
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        if _DPKT is None:  # pragma: no cover - requiere dependencia opcional
            raise PcapError("dpkt no está instalado; instale el extra 'network'.")

        head = stream.read(4)
        stream.seek(0)
        if head == _SNOOP_MAGIC[:4]:
            raise PcapError("El formato snoop no está soportado.")

        try:
            reader: Iterator[tuple[float, bytes]] = (
                _DPKT.pcapng.Reader(stream) if head == _PCAPNG_MAGIC else _DPKT.pcap.Reader(stream)
            )
            for index, (timestamp, frame) in enumerate(reader):
                if index >= self.max_packets:
                    return
                event = self._decode(timestamp, frame, index + 1)
                if event is not None:
                    yield event
        except PcapError:
            raise
        except (ValueError, OSError, _DPKT.dpkt.NeedData, _DPKT.dpkt.UnpackError) as exc:
            raise PcapError(f"Captura PCAP inválida: {exc}") from exc

    def _decode(self, timestamp: float, frame: bytes, packet_number: int) -> RawEvent | None:
        try:
            ethernet = _DPKT.ethernet.Ethernet(frame)
        except Exception:
            return None

        layer = ethernet.data
        fields: dict[str, object] = {
            "packet_no": packet_number,
            "frame_len": len(frame),
        }
        src_ip = dst_ip = None
        src_port = dst_port = None
        protocol: str | None = None
        message: str

        if isinstance(layer, _DPKT.ip.IP):
            protocol = _ip_protocol(layer.p)
            src_ip = _ip_text(layer.src)
            dst_ip = _ip_text(layer.dst)
            transport = layer.data
            if isinstance(transport, _DPKT.tcp.TCP):
                protocol = "tcp"
                src_port, dst_port = transport.sport, transport.dport
                flags = _tcp_flag_names(transport.flags)
                fields["tcp_flags"] = flags
                fields["payload_len"] = len(transport.data)
                _preview(fields, transport.data)
                message = f"TCP {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{flags or '-'}]"
                outcome = "failure" if "RST" in flags else None
            elif isinstance(transport, _DPKT.udp.UDP):
                protocol = "udp"
                src_port, dst_port = transport.sport, transport.dport
                message = f"UDP {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
                outcome = None
                _preview(fields, transport.data)
                if 53 in (src_port, dst_port):
                    _annotate_dns(fields, transport.data)
            elif isinstance(transport, _DPKT.icmp.ICMP):
                protocol = "icmp"
                icmp_name = _ICMP_TYPES.get(transport.type, f"type-{transport.type}")
                fields["icmp_type"] = transport.type
                message = f"ICMP {src_ip} -> {dst_ip} {icmp_name}"
                outcome = "failure" if transport.type == 3 else None
            else:
                message = f"IP protocol={layer.p} {src_ip} -> {dst_ip}"
                outcome = None
            fields["ttl"] = layer.ttl
            fields["ip_len"] = layer.len
        elif isinstance(layer, _DPKT.ip6.IP6):
            protocol = _ip_protocol(layer.nxt)
            src_ip = _ip_text(layer.src)
            dst_ip = _ip_text(layer.dst)
            transport6 = layer.data
            if isinstance(transport6, _DPKT.tcp.TCP):
                protocol = "tcp"
                src_port, dst_port = transport6.sport, transport6.dport
                fields["tcp_flags"] = _tcp_flag_names(transport6.flags)
                _preview(fields, transport6.data)
                message = f"TCP6 [{src_ip}]:{src_port} -> [{dst_ip}]:{dst_port}"
                outcome = None
            elif isinstance(transport6, _DPKT.udp.UDP):
                protocol = "udp"
                src_port, dst_port = transport6.sport, transport6.dport
                _preview(fields, transport6.data)
                message = f"UDP6 [{src_ip}]:{src_port} -> [{dst_ip}]:{dst_port}"
                outcome = None
            else:
                message = f"IPv6 next={layer.nxt} {src_ip} -> {dst_ip}"
                outcome = None
            fields["ip_len"] = layer.plen
        elif isinstance(layer, _DPKT.arp.ARP):
            protocol = "arp"
            src_ip = _ip_text(layer.spa)
            dst_ip = _ip_text(layer.tpa)
            message = f"ARP {_arp_op(layer.op)} {src_ip} -> {dst_ip}"
            outcome = None
        else:
            return None

        return RawEvent(
            parser=self.name,
            message=message,
            raw=message,
            source_type=self.source_type,
            ts_raw=_timestamp(timestamp),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            outcome=outcome,
            severity="info",
            fields=fields,
        )


def _preview(fields: dict[str, object], payload: object) -> None:
    if isinstance(payload, (bytes, bytearray)) and payload:
        fields["payload_preview"] = bytes(payload[:_PAYLOAD_PREVIEW]).hex()


def _timestamp(value: float) -> str:
    return datetime.fromtimestamp(value, tz=UTC).isoformat()


def _ip_text(raw: bytes) -> str:
    if len(raw) == 4:
        return ".".join(str(part) for part in raw)
    return str(ipaddress.ip_address(raw))


def _ip_protocol(number: int) -> str | None:
    return {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}.get(number)


def _tcp_flag_names(flags: int) -> str:
    return ",".join(name for bit, name in _TCP_FLAGS if flags & bit)


def _arp_op(op: int) -> str:
    return {1: "request", 2: "reply"}.get(op, f"op-{op}")


def _annotate_dns(fields: dict[str, object], payload: bytes) -> None:
    try:
        dns = _DPKT.dns.DNS(payload)
    except Exception:
        return
    fields["dns_id"] = dns.id
    fields["dns_qr"] = "response" if dns.qr == _DPKT.dns.DNS_R else "query"
    names = [question.name for question in dns.qd]
    if names:
        fields["dns_questions"] = names
