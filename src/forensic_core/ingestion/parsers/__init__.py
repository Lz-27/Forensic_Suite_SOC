"""Parsers de ingesta (F3): texto, estructurados, syslog, red y artefactos."""

from forensic_core.ingestion.parsers.plaintext import PlaintextParser, extract_timestamp_prefix

__all__ = ["PlaintextParser", "extract_timestamp_prefix"]
