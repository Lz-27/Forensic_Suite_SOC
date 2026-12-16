"""Proveedores CTI soportados y fábrica por credenciales (F4-06)."""

from __future__ import annotations

from collections.abc import Mapping

from forensic_core.intel.cti.providers.abuseipdb import AbuseIPDBProvider
from forensic_core.intel.cti.providers.base import BaseProvider, ProviderError, classify_score, dig
from forensic_core.intel.cti.providers.greynoise import GreyNoiseProvider
from forensic_core.intel.cti.providers.otx import OtxProvider
from forensic_core.intel.cti.providers.shodan import ShodanProvider
from forensic_core.intel.cti.providers.urlhaus import UrlhausProvider
from forensic_core.intel.cti.providers.virustotal import VirusTotalProvider

__all__ = [
    "PROVIDER_CLASSES",
    "AbuseIPDBProvider",
    "BaseProvider",
    "GreyNoiseProvider",
    "OtxProvider",
    "ProviderError",
    "ShodanProvider",
    "UrlhausProvider",
    "VirusTotalProvider",
    "build_providers",
    "classify_score",
    "dig",
    "provider_names",
]

PROVIDER_CLASSES: dict[str, type[BaseProvider]] = {
    "virustotal": VirusTotalProvider,
    "abuseipdb": AbuseIPDBProvider,
    "shodan": ShodanProvider,
    "greynoise": GreyNoiseProvider,
    "otx": OtxProvider,
    "urlhaus": UrlhausProvider,
}


def provider_names() -> tuple[str, ...]:
    return tuple(PROVIDER_CLASSES)


def build_providers(keys: Mapping[str, str | None] | None = None) -> list[BaseProvider]:
    """Crea un proveedor por nombre usando ``keys`` (sin clave quedan deshabilitados)."""

    credentials = keys or {}
    return [
        provider_class(credentials.get(name)) for name, provider_class in PROVIDER_CLASSES.items()
    ]
