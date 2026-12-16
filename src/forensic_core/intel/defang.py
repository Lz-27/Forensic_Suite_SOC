"""Defang/refang reversible de indicadores (F4-02).

``defang`` neutraliza URLs, dominios, IPs y correos para poder mostrarlos o
pegarlos en un informe sin riesgo de clic accidental. ``refang`` deshace la
ofuscación antes de extraer o enriquecer, de modo que ambas operaciones sean
simétricas para valores limpios.
"""

from __future__ import annotations

import re

__all__ = ["defang", "refang"]

_SCHEMES = {
    "http": "hxxp",
    "https": "hxxps",
    "ftp": "fxp",
    "ftps": "fxps",
}

_SCHEME_PATTERN = re.compile(r"(?i)\b(?:https?|ftps?)://")

_TOKEN_PATTERN = re.compile(r"(?<![\w.\-])(?:[\w\-]+\.)+[\w\-]+")

_EMAIL_PATTERN = re.compile(r"(?<![\w.+\-])[\w.+\-]+@[\w.\-]+")

_DEFANG_MARKERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}|<\s*dot\s*>"), "."),
    (re.compile(r"(?i)\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|<\s*\.\s*>"), "."),
    (re.compile(r"(?i)\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|<\s*at\s*>"), "@"),
    (re.compile(r"(?i)\[\s*@\s*\]|\(\s*@\s*\)|\{\s*@\s*\}"), "@"),
    (re.compile(r"(?i)\[\s*://\s*\]|\(\s*://\s*\)"), "://"),
    (re.compile(r"(?i)\[\s*:\s*\]|\(\s*:\s*\)"), ":"),
    (re.compile(r"(?i)\[\s*/\s*\]|\(\s*/\s*\)"), "/"),
)

_SCHEME_REFANG = re.compile(r"(?i)\b(?:hxxps|hxxp|fxps|fxp)(?=://)")


def defang(value: str) -> str:
    """Neutraliza esquemas, puntos y ``@`` de los indicadores del texto."""

    if not value:
        return value
    result = _SCHEME_PATTERN.sub(_defang_scheme, value)
    result = _EMAIL_PATTERN.sub(lambda match: match.group(0).replace("@", "[at]"), result)
    return _TOKEN_PATTERN.sub(lambda match: match.group(0).replace(".", "[.]"), result)


def refang(value: str) -> str:
    """Revierte los marcadores de ofuscación más habituales."""

    if not value:
        return value
    result = value
    for pattern, replacement in _DEFANG_MARKERS:
        result = pattern.sub(replacement, result)
    return _SCHEME_REFANG.sub(_refang_scheme, result)


def _defang_scheme(match: re.Match[str]) -> str:
    scheme = match.group(0)[:-3]
    replacement = _SCHEMES[scheme.lower()]
    if scheme.isupper():
        replacement = replacement.upper()
    return f"{replacement}://"


def _refang_scheme(match: re.Match[str]) -> str:
    scheme = match.group(0)
    replacement = {
        "hxxp": "http",
        "hxxps": "https",
        "fxp": "ftp",
        "fxps": "ftps",
    }[scheme.lower()]
    if scheme.isupper():
        replacement = replacement.upper()
    return replacement
