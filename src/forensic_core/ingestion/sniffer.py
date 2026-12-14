"""Detección de formato por extensión, magic bytes y heurística de contenido (F3-01).

El *sniffing* se hace en dos niveles: primero se identifican contenedores
binarios inequívocos (gzip, zip, EVTX, PCAP…) y, si el contenido es texto, se
aplican heurísticas baratas sobre la cabecera. Los parsers siguen declarando su
propio ``sniff()``; este módulo solo aporta señales objetivas y explicables.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TypeAlias

__all__ = [
    "EXTENSION_HINTS",
    "MAGIC_SIGNATURES",
    "FileFormat",
    "FormatGuess",
    "detect_formats",
    "guess_format",
    "looks_binary",
]

_SAMPLE_TEXT = 8192


class FileFormat(StrEnum):
    """Formatos/contenedores reconocidos por el sniffer."""

    GZIP = "gzip"
    BZIP2 = "bzip2"
    XZ = "xz"
    ZIP = "zip"
    TAR = "tar"
    EVTX = "evtx"
    PCAP = "pcap"
    PCAPNG = "pcapng"
    SQLITE = "sqlite"
    XML = "xml"
    JSON = "json"
    NDJSON = "ndjson"
    CSV = "csv"
    SYSLOG = "syslog"
    CEF = "cef"
    LEEF = "leef"
    APACHE = "apache"
    IIS = "iis"
    FIREWALL = "firewall"
    POWERSHELL = "powershell"
    BASH_HISTORY = "bash_history"
    TEXT = "text"
    BINARY = "binary"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class MagicSignature:
    """Firma binaria: formato, desplazamiento y confianza."""

    format: FileFormat
    magic: bytes
    offset: int = 0
    score: float = 1.0
    reason: str = ""


AddGuess: TypeAlias = Callable[[FileFormat, float, str], None]

MAGIC_SIGNATURES: tuple[MagicSignature, ...] = (
    MagicSignature(FileFormat.GZIP, b"\x1f\x8b", reason="gzip header"),
    MagicSignature(FileFormat.BZIP2, b"BZh", reason="bzip2 header"),
    MagicSignature(FileFormat.XZ, b"\xfd7zXZ\x00", reason="xz header"),
    MagicSignature(FileFormat.ZIP, b"PK\x03\x04", reason="zip local header"),
    MagicSignature(FileFormat.ZIP, b"PK\x05\x06", reason="zip empty archive"),
    MagicSignature(FileFormat.ZIP, b"PK\x07\x08", reason="zip spanned archive"),
    MagicSignature(FileFormat.PCAPNG, b"\x0a\x0d\x0d\x0a", reason="pcapng block header"),
    MagicSignature(FileFormat.PCAP, b"\xd4\xc3\xb2\xa1", reason="pcap little-endian"),
    MagicSignature(FileFormat.PCAP, b"\xa1\xb2\xc3\xd4", reason="pcap big-endian"),
    MagicSignature(FileFormat.PCAP, b"\x4d\x3c\xb2\xa1", reason="pcap ns little-endian"),
    MagicSignature(FileFormat.PCAP, b"\xa1\xb2\x3c\x4d", reason="pcap ns big-endian"),
    MagicSignature(FileFormat.EVTX, b"ElfFile\x00", reason="Windows EVTX"),
    MagicSignature(FileFormat.SQLITE, b"SQLite format 3\x00", reason="SQLite database"),
    MagicSignature(FileFormat.TAR, b"ustar", offset=257, score=0.9, reason="tar ustar"),
)

EXTENSION_HINTS: dict[str, FileFormat] = {
    ".gz": FileFormat.GZIP,
    ".bz2": FileFormat.BZIP2,
    ".xz": FileFormat.XZ,
    ".zip": FileFormat.ZIP,
    ".tar": FileFormat.TAR,
    ".evtx": FileFormat.EVTX,
    ".pcap": FileFormat.PCAP,
    ".pcapng": FileFormat.PCAPNG,
    ".json": FileFormat.JSON,
    ".ndjson": FileFormat.NDJSON,
    ".jsonl": FileFormat.NDJSON,
    ".csv": FileFormat.CSV,
    ".tsv": FileFormat.CSV,
    ".xml": FileFormat.XML,
    ".log": FileFormat.TEXT,
    ".txt": FileFormat.TEXT,
    ".conf": FileFormat.TEXT,
    ".config": FileFormat.TEXT,
}

_EXTENSION_BONUS = 0.35
_CONTENT_SCORE = 0.8
_MAGIC_SCORE = 1.0


@dataclass(frozen=True, slots=True)
class FormatGuess:
    """Hipótesis de formato con su puntuación y motivo auditable."""

    format: FileFormat
    score: float
    reason: str


def detect_formats(head: bytes, path: Path | None = None) -> list[FormatGuess]:
    """Devuelve hipótesis ordenadas de mayor a menor puntuación.

    ``head`` debe contener al menos los primeros 512 bytes del archivo para
    detectar TAR; las firmas se comprueban siempre sobre esa muestra.
    """

    guesses: dict[FileFormat, FormatGuess] = {}

    def add(fmt: FileFormat, score: float, reason: str) -> None:
        current = guesses.get(fmt)
        if current is None or score > current.score:
            guesses[fmt] = FormatGuess(fmt, min(1.0, score), reason)

    for signature in MAGIC_SIGNATURES:
        start = signature.offset
        end = start + len(signature.magic)
        if head[start:end] == signature.magic:
            add(signature.format, signature.score * _MAGIC_SCORE, signature.reason)

    if path is not None:
        hinted = EXTENSION_HINTS.get(path.suffix.lower())
        if hinted is not None:
            add(hinted, _EXTENSION_BONUS, f"extension {path.suffix.lower()}")

    _sniff_text(head, add)

    return sorted(guesses.values(), key=lambda item: item.score, reverse=True)


def guess_format(head: bytes, path: Path | None = None) -> FileFormat:
    """Atajo que devuelve la mejor hipótesis (o ``UNKNOWN``)."""

    guesses = detect_formats(head, path)
    return guesses[0].format if guesses else FileFormat.UNKNOWN


def looks_binary(head: bytes) -> bool:
    """Heurística conservadora: NUL o una proporción alta de bytes de control."""

    if not head:
        return False
    if b"\x00" in head[:1024]:
        return True
    control = sum(1 for byte in head if byte < 0x09 or 0x0E <= byte < 0x20)
    return control / len(head) > 0.30


def _sniff_text(head: bytes, add: AddGuess) -> None:
    """Heurísticas sobre contenido textual (no binario)."""

    if not head or looks_binary(head):
        if head:
            add(FileFormat.BINARY, 0.5, "contenido binario no reconocido")
        return

    sample = head[:_SAMPLE_TEXT]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = sample.decode("cp1252")
        except UnicodeDecodeError:
            add(FileFormat.BINARY, 0.4, "texto no decodificable")
            return
    else:
        add(FileFormat.TEXT, 0.35, "UTF-8 decodificable")

    stripped = text.lstrip("\ufeff \t\r\n")
    lowered = stripped.lower()

    if lowered.startswith("<?xml") or (
        lowered.startswith("<") and ">" in lowered[:512] and not lowered.startswith("<13>")
    ):
        add(FileFormat.XML, _CONTENT_SCORE, "cabecera XML")
    if stripped.startswith(("{", "[")):
        add(FileFormat.JSON, _CONTENT_SCORE - 0.05, "documento JSON")
    first_line = stripped.splitlines()[0] if stripped else ""
    if _looks_like_syslog(first_line):
        add(FileFormat.SYSLOG, _CONTENT_SCORE, "prefijo PRI syslog")
    if first_line.startswith("CEF:"):
        add(FileFormat.CEF, _CONTENT_SCORE, "cabecera CEF")
    if first_line.startswith("LEEF:"):
        add(FileFormat.LEEF, _CONTENT_SCORE, "cabecera LEEF")
    if _looks_like_apache(text):
        add(FileFormat.APACHE, _CONTENT_SCORE, "log combinado Apache/Nginx")
    if "#Software: Microsoft Internet Information Services" in text or "#Fields:" in text:
        add(FileFormat.IIS, _CONTENT_SCORE, "W3C IIS")
    if _looks_like_ndjson(text):
        add(FileFormat.NDJSON, _CONTENT_SCORE - 0.1, "una o más líneas JSON")
    if _looks_like_csv(text):
        add(FileFormat.CSV, 0.55, "separador consistente")
    if "PSReadLine" in text or ("CommandLine" in text and "Microsoft.PowerShell" in text):
        add(FileFormat.POWERSHELL, 0.6, "historial de PowerShell")
    if _looks_like_bash_history(text):
        add(FileFormat.BASH_HISTORY, 0.5, "historial de shell")


def _looks_like_syslog(line: str) -> bool:
    if not line.startswith("<"):
        return False
    closing = line.find(">")
    if closing < 2 or closing > 4:
        return False
    return line[1:closing].isdigit()


def _looks_like_apache(text: str) -> bool:
    first = text.splitlines()[0] if text else ""
    return first.count(" ") >= 5 and ('] "' in first or " - - [" in first or "HTTP/" in first)


def _looks_like_ndjson(text: str) -> bool:
    lines = [line for line in text.splitlines()[:5] if line.strip()]
    return bool(lines) and all(line.lstrip().startswith(("{", "[")) for line in lines)


def _looks_like_csv(text: str) -> bool:
    lines = [line for line in text.splitlines()[:5] if line.strip()]
    if len(lines) < 2:
        return False
    for delimiter in (",", ";", "\t", "|"):
        counts = {line.count(delimiter) for line in lines}
        if len(counts) == 1 and counts.pop() >= 1:
            return True
    return False


def _looks_like_bash_history(text: str) -> bool:
    lines = [line for line in text.splitlines()[:5] if line.strip()]
    if not lines:
        return False
    commands = ("sudo ", "cd ", "ls", "cat ", "ssh ", "curl ", "wget ", "apt ", "git ")
    return sum(line.startswith(commands) for line in lines) >= max(1, len(lines) // 2)
