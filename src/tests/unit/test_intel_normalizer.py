"""F4-03: normalización canónica, deduplicación y ventana de ocurrencias."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from forensic_core.domain.ioc import IoCType
from forensic_core.intel.extractors import extract_iocs
from forensic_core.intel.normalizer import (
    IocNormalizer,
    normalize_iocs,
    normalize_value,
    unique_key,
)

pytestmark = pytest.mark.unit

OBSERVED = datetime(2026, 1, 11, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("ioc_type", "raw", "expected"),
    [
        (IoCType.IPV4, "8.8.8.8", "8.8.8.8"),
        (IoCType.IPV6, "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        (IoCType.DOMAIN, "Evil.Example.COM.", "evil.example.com"),
        (IoCType.URL, "HTTP://Evil.Example.COM:80/a?b=1#frag", "http://evil.example.com/a?b=1"),
        (IoCType.URL, "https://evil.example.com", "https://evil.example.com/"),
        (IoCType.URL, "https://evil.example.com:8443/x", "https://evil.example.com:8443/x"),
        (IoCType.EMAIL, "Bob@Corp.Example.COM.", "Bob@corp.example.com"),
        (IoCType.MD5, "D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"),
        (IoCType.SHA256, "A" * 64, "a" * 64),
        (IoCType.CVE, "cve-2024-12345", "CVE-2024-12345"),
        (IoCType.MAC, "AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"),
        (IoCType.MAC, "aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"),
        (
            IoCType.REGISTRY,
            "HKEY_LOCAL_MACHINE/Software/Microsoft",
            r"HKLM\SOFTWARE\MICROSOFT",
        ),
        (IoCType.USER_AGENT, "  curl/8.0   (demo) ", "curl/8.0 (demo)"),
        (IoCType.JWT, " eyJhbGciOi.eyJzdWIi.c2ln ", "eyJhbGciOi.eyJzdWIi.c2ln"),
    ],
)
def test_normalize_value(ioc_type: IoCType, raw: str, expected: str) -> None:
    assert normalize_value(ioc_type, raw) == expected


def test_refangs_before_normalizing() -> None:
    assert normalize_value(IoCType.DOMAIN, "Evil[.]Example[.]COM") == "evil.example.com"
    assert normalize_value(IoCType.URL, "hxxp://evil[.]example[.]com/a") == (
        "http://evil.example.com/a"
    )


@pytest.mark.parametrize(
    ("ioc_type", "raw"),
    [
        (IoCType.IPV4, "999.1.1.1"),
        (IoCType.IPV4, "2001:db8::1"),
        (IoCType.IPV6, "8.8.8.8"),
        (IoCType.DOMAIN, ".."),
        (IoCType.URL, "evil.example.com/ruta"),
        (IoCType.URL, "gopher://evil.example.com/x"),
        (IoCType.EMAIL, "sin-arroba.example.com"),
        (IoCType.MD5, "no-es-hexadecimal"),
        (IoCType.CVE, "CVE-20XX-1234"),
        (IoCType.MAC, "aa:bb:cc:dd:ee"),
        (IoCType.REGISTRY, "HKLM"),
        (IoCType.IPV4, "   "),
    ],
)
def test_invalid_values_raise(ioc_type: IoCType, raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_value(ioc_type, raw)


def test_consolidate_dedupes_and_counts_occurrences() -> None:
    indicators = [
        *extract_iocs("http://evil.example.com/a y http://evil.example.com/a#x"),
        *extract_iocs("2001:0DB8::1 y 2001:db8:0:0:0:0:0:1"),
        *extract_iocs("8.8.8.8"),
    ]

    iocs = normalize_iocs(indicators, case_id=7, observed_at=OBSERVED)

    assert [(ioc.type, ioc.value_norm, ioc.count) for ioc in iocs] == [
        (IoCType.URL, "http://evil.example.com/a", 2),
        (IoCType.IPV6, "2001:db8::1", 2),
        (IoCType.IPV4, "8.8.8.8", 1),
    ]
    assert all(ioc.case_id == 7 for ioc in iocs)
    assert all(ioc.first_seen == OBSERVED and ioc.last_seen == OBSERVED for ioc in iocs)


def test_consolidate_preserves_first_observed_value() -> None:
    indicators = extract_iocs("HTTP://Evil.Example.COM/a y http://evil.example.com/a")

    iocs = normalize_iocs(indicators, case_id=1, observed_at=OBSERVED)

    assert len(iocs) == 1
    assert iocs[0].value == "HTTP://Evil.Example.COM/a"
    assert iocs[0].value_norm == "http://evil.example.com/a"


def test_consolidate_normalizes_naive_timestamps_to_utc() -> None:
    naive = datetime(2026, 1, 11, 12, 0)

    iocs = normalize_iocs(extract_iocs("8.8.8.8"), case_id=1, observed_at=naive)

    assert iocs[0].first_seen.tzinfo == UTC


def test_observing_later_extends_window() -> None:
    normalizer = IocNormalizer()
    first = normalizer.consolidate(extract_iocs("8.8.8.8"), case_id=1, observed_at=OBSERVED)
    assert first[0].count == 1

    later = OBSERVED + timedelta(minutes=5)
    second = normalizer.consolidate(extract_iocs("8.8.8.8"), case_id=1, observed_at=later)

    assert second[0].first_seen == later
    assert second[0].last_seen == later


def test_consolidate_is_deterministic() -> None:
    indicators = extract_iocs("8.8.8.8 y evil.example.com y 1.1.1.1")

    first = normalize_iocs(indicators, case_id=1, observed_at=OBSERVED)
    second = normalize_iocs(indicators, case_id=1, observed_at=OBSERVED)

    assert [ioc.model_dump() for ioc in first] == [ioc.model_dump() for ioc in second]


def test_unique_key_matches_repository_identity() -> None:
    assert unique_key(3, IoCType.DOMAIN, "evil.example.com") == (
        3,
        IoCType.DOMAIN,
        "evil.example.com",
    )
    with pytest.raises(ValueError):
        unique_key(0, IoCType.DOMAIN, "evil.example.com")
