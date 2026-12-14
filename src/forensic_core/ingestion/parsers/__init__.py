"""Parsers de ingesta (F3): texto, estructurados, syslog, red y artefactos."""

from forensic_core.ingestion.parsers.csv import CsvParser
from forensic_core.ingestion.parsers.json import JsonParser
from forensic_core.ingestion.parsers.plaintext import PlaintextParser, extract_timestamp_prefix
from forensic_core.ingestion.parsers.syslog import SyslogParser
from forensic_core.ingestion.parsers.xml import XmlParser

__all__ = [
    "CsvParser",
    "JsonParser",
    "PlaintextParser",
    "SyslogParser",
    "XmlParser",
    "extract_timestamp_prefix",
]
