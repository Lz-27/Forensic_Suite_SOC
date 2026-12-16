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
    "ComponentContribution",
    "ComponentSpec",
    "DEFAULT_PSL_PATH",
    "ExtractedIndicator",
    "ExtractionOptions",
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
    "default_scoring_config",
    "defang",
    "extract_iocs",
    "is_private_ip",
    "load_cloud_networks",
    "load_scoring_config",
    "load_tor_exit_nodes",
    "normalize_iocs",
    "normalize_value",
    "refang",
    "unique_key",
]
