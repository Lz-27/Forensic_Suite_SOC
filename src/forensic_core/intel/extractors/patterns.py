"""Expresiones regulares del extractor multi-tipo (F4-01).

Todas las coincidencias se validan después con ``ipaddress``, ``urllib`` o la
Public Suffix List: el regex solo propone candidatos, nunca decide solo.
"""

from __future__ import annotations

import re

__all__ = [
    "CVE_PATTERN",
    "DOMAIN_PATTERN",
    "EMAIL_PATTERN",
    "HASH_PATTERN",
    "IPV4_PATTERN",
    "IPV6_MAPPED_PATTERN",
    "IPV6_PATTERN",
    "JWT_PATTERN",
    "MAC_PATTERN",
    "REGISTRY_PATTERN",
    "URL_PATTERN",
    "USER_AGENT_HEADER_PATTERN",
    "USER_AGENT_PATTERN",
]

URL_PATTERN = re.compile(
    r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]{3,2048}",
    re.IGNORECASE,
)

EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9.-])"
)

JWT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"
    r"(?![A-Za-z0-9_-])"
)

REGISTRY_PATTERN = re.compile(
    r"(?i)\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|"
    r"HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)(?:\\[^\\\s\"'<>|]+)+"
)

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

HASH_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f])(?:"
    r"[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32}"
    r")(?![0-9A-Fa-f])"
)

MAC_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:.-])(?:"
    r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
    r")(?![0-9A-Fa-f])"
)

IPV6_MAPPED_PATTERN = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){1,6}(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![0-9A-Za-z:])(?!\.[0-9A-Za-z])"
)

IPV6_PATTERN = re.compile(
    r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Za-z:])(?!\.[0-9A-Za-z])"
)

IPV4_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")

USER_AGENT_HEADER_PATTERN = re.compile(
    r"(?im)^[ \t]*user-agent[ \t]*:[ \t]*(?P<ua>[^\r\n]{3,1024})"
)

USER_AGENT_PATTERN = re.compile(
    r"(?i)(?:"
    r"Mozilla/\d+\.\d+ \([^)\r\n]{0,256}\)(?:[ \t][^\s\r\n]{0,64}){0,8}"
    r"|curl/\d+(?:\.\d+){0,3}"
    r"|(?:python-requests|python-urllib|go-http-client|libwww-perl|okhttp|wget|sqlmap|nmap|nikto|masscan|zgrab)/[0-9][^\s\"']{0,64}"
    r")"
)

DOMAIN_PATTERN = re.compile(
    r"(?<![0-9A-Za-z_@.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
    r"(?![0-9A-Za-z_-])"
)
