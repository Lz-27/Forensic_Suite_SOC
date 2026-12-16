"""Public Suffix List offline para validar y agrupar dominios (F4-01).

El núcleo no descarga la PSL: se empaqueta un subconjunto curado y se permite
inyectar una copia completa mediante ``PublicSuffixList.from_file``. Sin una
regla que cubra el sufijo, el valor **no** se considera dominio: así se evitan
falsos positivos como ``fichero.unknownext``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from pathlib import Path

__all__ = ["DEFAULT_PSL_PATH", "PublicSuffixList"]

DEFAULT_PSL_PATH = Path(__file__).with_name("resources") / "public_suffixes.txt"


class PublicSuffixList:
    """Reglas PSL normales, comodín (``*.``) y de excepción (``!``)."""

    __slots__ = ("_exceptions", "_normal", "_wildcard")

    def __init__(self, rules: Iterable[str]) -> None:
        normal: set[str] = set()
        wildcard: set[str] = set()
        exceptions: set[str] = set()
        for raw in rules:
            rule = raw.strip().lower()
            if not rule or rule.startswith("//"):
                continue
            rule = rule.rstrip(".")
            if rule.startswith("!"):
                exceptions.add(rule[1:])
            elif rule.startswith("*."):
                wildcard.add(rule[2:])
            else:
                normal.add(rule)
        self._normal = frozenset(normal)
        self._wildcard = frozenset(wildcard)
        self._exceptions = frozenset(exceptions)

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_PSL_PATH) -> PublicSuffixList:
        """Carga reglas desde un fichero en formato PSL."""

        return cls(Path(path).read_text(encoding="utf-8").splitlines())

    @classmethod
    def default(cls) -> PublicSuffixList:
        """Instancia compartida del subconjunto empaquetado."""

        return _DEFAULT

    def public_suffix(self, domain: str) -> str | None:
        """Sufijo público más específico o ``None`` si no hay regla aplicable."""

        labels = _labels(domain)
        if not labels:
            return None

        # Las excepciones tienen prioridad y ceden el sufijo al padre.
        for index in range(len(labels)):
            candidate = ".".join(labels[index:])
            if candidate in self._exceptions:
                parent = ".".join(labels[index + 1 :])
                return parent or None

        for index in range(len(labels)):
            candidate = ".".join(labels[index:])
            if candidate in self._normal:
                return candidate
            if index + 1 < len(labels):
                parent = ".".join(labels[index + 1 :])
                if parent in self._wildcard:
                    return candidate
        return None

    def registered_domain(self, domain: str) -> str | None:
        """Dominio registrable (``ejemplo.co.uk``) o ``None`` si no aplica."""

        suffix = self.public_suffix(domain)
        if suffix is None:
            return None
        labels = _labels(domain)
        suffix_labels = suffix.split(".")
        if len(labels) <= len(suffix_labels):
            return None
        return ".".join(labels[-(len(suffix_labels) + 1) :])

    def is_public_suffix(self, domain: str) -> bool:
        """Indica si el valor completo es exactamente un sufijo público."""

        suffix = self.public_suffix(domain)
        return suffix is not None and suffix == ".".join(_labels(domain))

    def is_registrable(self, domain: str) -> bool:
        """``True`` si el dominio tiene una etiqueta propia bajo un sufijo válido."""

        return self.registered_domain(domain) is not None

    def __contains__(self, rule: str) -> bool:
        return rule.lower().rstrip(".") in self._normal


def _labels(domain: str) -> list[str]:
    value = domain.strip().lower().rstrip(".")
    if not value or value.startswith(".") or ".." in value:
        return []
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return []
    labels = value.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return []
    return labels


_DEFAULT = PublicSuffixList.from_file()
