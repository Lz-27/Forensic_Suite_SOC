"""Threat Intelligence, GeoIP, extracción y scoring (F4)."""

from forensic_core.intel.defang import defang, refang
from forensic_core.intel.extractors import (
    DEFAULT_PSL_PATH,
    ExtractedIndicator,
    ExtractionOptions,
    IocExtractor,
    PublicSuffixList,
    extract_iocs,
)
from forensic_core.intel.geoip import (
    GeoIpCache,
    GeoIpDatabase,
    GeoIpRecord,
    GeoIpResolver,
    open_geoip_database,
)
from forensic_core.intel.ip_classifier import (
    IPClass,
    IPClassification,
    OfflineIntel,
    classify_ip,
    is_private_ip,
    load_cloud_networks,
    load_tor_exit_nodes,
)
from forensic_core.intel.normalizer import (
    IocNormalizer,
    normalize_iocs,
    normalize_value,
    unique_key,
)
from forensic_core.intel.scoring import (
    ComponentContribution,
    ComponentSpec,
    RiskAssessment,
    RiskScorer,
    ScoringConfig,
    SignalContribution,
    SignalSpec,
    default_scoring_config,
    load_scoring_config,
)

__all__ = [
    "DEFAULT_PSL_PATH",
    "ComponentContribution",
    "ComponentSpec",
    "ExtractedIndicator",
    "ExtractionOptions",
    "GeoIpCache",
    "GeoIpDatabase",
    "GeoIpRecord",
    "GeoIpResolver",
    "IPClass",
    "IPClassification",
    "IocExtractor",
    "IocNormalizer",
    "OfflineIntel",
    "PublicSuffixList",
    "RiskAssessment",
    "RiskScorer",
    "ScoringConfig",
    "SignalContribution",
    "SignalSpec",
    "classify_ip",
    "defang",
    "default_scoring_config",
    "extract_iocs",
    "is_private_ip",
    "load_cloud_networks",
    "load_scoring_config",
    "load_tor_exit_nodes",
    "normalize_iocs",
    "normalize_value",
    "open_geoip_database",
    "refang",
    "unique_key",
]
