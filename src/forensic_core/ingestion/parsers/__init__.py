"""Parsers de ingesta (F3): texto, estructurados, syslog, red y artefactos."""

from forensic_core.ingestion.parsers.artifacts import (
    BashHistoryParser,
    PowerShellHistoryParser,
)
from forensic_core.ingestion.parsers.cef import CefParser, LeefParser
from forensic_core.ingestion.parsers.csv import CsvParser
from forensic_core.ingestion.parsers.evtx import EvtxParser
from forensic_core.ingestion.parsers.firewall import NetfilterParser, PfSenseFilterlogParser
from forensic_core.ingestion.parsers.json import JsonParser
from forensic_core.ingestion.parsers.pcap import PcapParser
from forensic_core.ingestion.parsers.plaintext import PlaintextParser, extract_timestamp_prefix
from forensic_core.ingestion.parsers.syslog import SyslogParser
from forensic_core.ingestion.parsers.web import ApacheAccessParser, IisW3cParser
from forensic_core.ingestion.parsers.xml import XmlParser

__all__ = [
    "ApacheAccessParser",
    "BashHistoryParser",
    "CefParser",
    "CsvParser",
    "EvtxParser",
    "IisW3cParser",
    "JsonParser",
    "LeefParser",
    "NetfilterParser",
    "PcapParser",
    "PfSenseFilterlogParser",
    "PlaintextParser",
    "PowerShellHistoryParser",
    "SyslogParser",
    "XmlParser",
    "extract_timestamp_prefix",
]
