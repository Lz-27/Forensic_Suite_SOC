"""Parsers de artefactos de shell: PowerShell y Bash (F3-09).

Ambos formatos son texto con una orden por línea y continuaciones con carácter
de escape (backtick en PowerShell, barra invertida en Bash). El parser marca
patrones de riesgo habituales en respuesta a incidentes (descarga y ejecución en
memoria, codificación Base64, herramientas *living-off-the-land*) y convierte a
UTC los marcadores de tiempo de Bash (``#<epoch>``).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Final

from forensic_core.ingestion.parsers._fields import infer_outcome
from forensic_core.ingestion.parsers._textio import (
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_LINES,
    iter_text_lines,
)
from forensic_core.ingestion.sniffer import looks_binary
from forensic_core.ports.parsing import ParseContext, RawEvent

__all__ = ["BashHistoryParser", "PowerShellHistoryParser"]

_POWERSHELL_SUSPICIOUS: Final[re.Pattern[str]] = re.compile(
    r"\b(invoke-expression|iex\b|invoke-webrequest|downloadstring|downloadfile|"
    r"encodedcommand|frombase64string|bitsadmin|certutil|mshta|regsvr32|rundll32|"
    r"add-type|reflection\.assembly|mimikatz|amsiutils)\b",
    re.IGNORECASE,
)
_BASH_SUSPICIOUS: Final[re.Pattern[str]] = re.compile(
    r"(\bcurl\b[^|]*\|\s*(?:ba)?sh\b|\bwget\b[^|]*\|\s*(?:ba)?sh\b|"
    r"\bchmod\s+777\b|/etc/shadow|nc\s+-[elp]|ncat\s|base64\s+-d|"
    r"history\s+-c|unset\s+HISTFILE|rm\s+-rf\s+/)",
    re.IGNORECASE,
)
_BASH_TIMESTAMP = re.compile(r"^#(?P<epoch>\d{9,11})$")
_PS_HISTORY_NAMES: Final[frozenset[str]] = frozenset(
    {"consolehost_history.txt", "psreadline_history.txt"}
)


class PowerShellHistoryParser:
    """Parser del historial de PSReadLine (``ConsoleHost_history.txt``)."""

    name = "powershell_history"

    def __init__(
        self,
        *,
        source_type: str = "os_artifact",
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_lines: int = DEFAULT_MAX_LINES,
    ) -> None:
        if max_line_bytes < 1 or max_lines < 1:
            raise ValueError("Los límites deben ser >= 1.")
        self.source_type = source_type
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if not head or looks_binary(head):
            return 0.0
        if path.name.casefold() in _PS_HISTORY_NAMES:
            self.last_sniff_reason = "nombre de historial PowerShell"
            return 0.97
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
        if "PSReadLine" in text or "Microsoft.PowerShell" in text:
            self.last_sniff_reason = "referencia a PSReadLine"
            return 0.8
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        pending: list[str] = []
        pending_number = 0
        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            stripped = line.text.rstrip("\r\n")
            if not stripped.strip() and not pending:
                continue
            if not pending:
                pending_number = line.number
            pending.append(stripped)
            if stripped.rstrip().endswith("`"):
                continue
            yield self._build(pending, pending_number)
            pending = []
        if pending:
            yield self._build(pending, pending_number)

    def _build(self, lines: list[str], line_number: int) -> RawEvent:
        command = "\n".join(lines)
        suspicious = _POWERSHELL_SUSPICIOUS.search(command)
        return RawEvent(
            parser=self.name,
            message=command,
            raw=command,
            source_type=self.source_type,
            outcome=infer_outcome(command),
            severity="high" if suspicious else "info",
            fields={
                "shell": "powershell",
                "line_no": line_number,
                "line_count": len(lines),
                "suspicious": bool(suspicious),
            },
        )


class BashHistoryParser:
    """Parser de ``.bash_history`` con soporte de marcas ``#<epoch>``."""

    name = "bash_history"

    def __init__(
        self,
        *,
        source_type: str = "os_artifact",
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
        max_lines: int = DEFAULT_MAX_LINES,
    ) -> None:
        if max_line_bytes < 1 or max_lines < 1:
            raise ValueError("Los límites deben ser >= 1.")
        self.source_type = source_type
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines
        self.last_sniff_reason = ""

    def sniff(self, head: bytes, path: Path) -> float:
        if not head or looks_binary(head):
            return 0.0
        if path.name.casefold() in {".bash_history", "bash_history"}:
            self.last_sniff_reason = "nombre .bash_history"
            return 0.98
        text = head.decode("utf-8", errors="replace").lstrip("\ufeff")
        commands = (
            "sudo ",
            "cd ",
            "ls",
            "cat ",
            "ssh ",
            "curl ",
            "wget ",
            "apt ",
            "git ",
        )
        lines = [line for line in text.splitlines()[:5] if line.strip()]
        if lines and sum(line.startswith(commands) for line in lines) >= max(1, len(lines) // 2):
            self.last_sniff_reason = "comandos de shell"
            return 0.7
        return 0.0

    def parse(self, stream: BinaryIO, ctx: ParseContext) -> Iterator[RawEvent]:
        pending: list[str] = []
        pending_number = 0
        pending_ts: str | None = None
        next_ts: str | None = None

        for line in iter_text_lines(
            stream,
            max_line_bytes=self.max_line_bytes,
            max_lines=self.max_lines,
        ):
            stripped = line.text.rstrip("\r\n")
            timestamp = _BASH_TIMESTAMP.match(stripped)
            if timestamp is not None and not pending:
                next_ts = _epoch_to_iso(timestamp.group("epoch"))
                continue
            if not stripped.strip() and not pending:
                continue
            if not pending:
                pending_number = line.number
                pending_ts = next_ts
                next_ts = None
            pending.append(stripped)
            if stripped.endswith("\\"):
                continue
            yield self._build(pending, pending_number, pending_ts)
            pending = []
        if pending:
            yield self._build(pending, pending_number, pending_ts)

    def _build(self, lines: list[str], line_number: int, ts_raw: str | None) -> RawEvent:
        command = "\n".join(lines)
        suspicious = _BASH_SUSPICIOUS.search(command)
        return RawEvent(
            parser=self.name,
            message=command,
            raw=command,
            source_type=self.source_type,
            ts_raw=ts_raw,
            outcome=infer_outcome(command),
            severity="high" if suspicious else "info",
            fields={
                "shell": "bash",
                "line_no": line_number,
                "line_count": len(lines),
                "suspicious": bool(suspicious),
            },
        )


def _epoch_to_iso(value: str) -> str | None:
    try:
        moment = datetime.fromtimestamp(int(value), tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.isoformat()
