"""F4-01: extractor multi-tipo y validación con Public Suffix List."""

from __future__ import annotations

import itertools

import pytest
from forensic_core.domain.ioc import IoCType
from forensic_core.intel.extractors import (
    ExtractedIndicator,
    ExtractionOptions,
    IocExtractor,
    PublicSuffixList,
    extract_iocs,
)
from hypothesis import given
from hypothesis import strategies as st

pytestmark = pytest.mark.unit


def _by_type(text: str) -> dict[IoCType, list[str]]:
    result: dict[IoCType, list[str]] = {}
    for indicator in extract_iocs(text):
        result.setdefault(indicator.type, []).append(indicator.value)
    return result


def test_extracts_ipv4_and_ipv6_validated() -> None:
    found = _by_type("Origen 8.8.8.8, IPv6 2001:4860:4860::8888 y privada 10.0.0.5.")

    assert found[IoCType.IPV4] == ["8.8.8.8", "10.0.0.5"]
    assert found[IoCType.IPV6] == ["2001:4860:4860::8888"]


def test_rejects_invalid_ip_addresses() -> None:
    found = _by_type("999.1.1.1 y 1.2.3.4.5 y 300.300.300.300")

    assert IoCType.IPV4 not in found
    assert IoCType.IPV6 not in found


def test_ipv4_mapped_ipv6_is_one_indicator() -> None:
    found = _by_type("conexion ::ffff:192.0.2.1 registrada")

    assert found[IoCType.IPV6] == ["::ffff:192.0.2.1"]
    assert IoCType.IPV4 not in found


def test_domains_respect_public_suffix_list() -> None:
    found = _by_type("evil.co.uk, co.uk, file.txt y api.example.com")

    assert found[IoCType.DOMAIN] == ["evil.co.uk", "api.example.com"]


def test_url_does_not_duplicate_host_indicators() -> None:
    found = _by_type('GET https://evil.example.com/a?b=1 HTTP/1.1 "Mozilla/5.0"')

    assert found[IoCType.URL] == ["https://evil.example.com/a?b=1"]
    assert IoCType.DOMAIN not in found


def test_email_does_not_duplicate_domain() -> None:
    found = _by_type("contacto: bob@corp.example.com")

    assert found[IoCType.EMAIL] == ["bob@corp.example.com"]
    assert IoCType.DOMAIN not in found


def test_hashes_are_classified_by_length() -> None:
    text = " ".join(
        (
            "a" * 32,
            "b" * 40,
            "c" * 64,
            "d" * 128,
        )
    )

    found = _by_type(text)

    assert found[IoCType.MD5] == ["a" * 32]
    assert found[IoCType.SHA1] == ["b" * 40]
    assert found[IoCType.SHA256] == ["c" * 64]
    assert found[IoCType.SHA512] == ["d" * 128]


def test_cve_is_normalized_to_uppercase() -> None:
    found = _by_type("afecta a cve-2024-12345 y CVE-2023-0001")

    assert found[IoCType.CVE] == ["CVE-2024-12345", "CVE-2023-0001"]


def test_registry_paths() -> None:
    text = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run y HKEY_CURRENT_USER\Software\App"

    found = _by_type(text)

    assert found[IoCType.REGISTRY] == [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKEY_CURRENT_USER\Software\App",
    ]


def test_mac_is_not_confused_with_ipv6() -> None:
    found = _by_type("MAC aa:bb:cc:dd:ee:ff y 0011.2233.4455")

    assert found[IoCType.MAC] == ["aa:bb:cc:dd:ee:ff", "0011.2233.4455"]
    assert IoCType.IPV6 not in found


def test_jwt_and_user_agent() -> None:
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWRlbW8"
    text = (
        f"Authorization: Bearer {token}\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\n"
    )

    found = _by_type(text)

    assert found[IoCType.JWT] == [token]
    assert found[IoCType.USER_AGENT] == [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    ]


def test_standalone_user_agent() -> None:
    found = _by_type("peticion con curl/8.0 y python-requests/2.31.0")

    assert found[IoCType.USER_AGENT] == ["curl/8.0", "python-requests/2.31.0"]


def test_allowlist_permits_internal_domains() -> None:
    extractor = IocExtractor(options=ExtractionOptions(allowlist=("corp.local",)))

    values = [item.value for item in extractor.extract("host dc01.corp.local activo")]

    assert values == ["dc01.corp.local"]


def test_denylist_filters_noise() -> None:
    extractor = IocExtractor(options=ExtractionOptions(denylist=("example.com",)))

    values = [item.value for item in extractor.extract("a.example.com y b.example.org")]

    assert values == ["b.example.org"]


def test_positions_point_to_original_text() -> None:
    text = "Origen 8.8.8.8, dominio evil.example.com y hash " + "e" * 64
    indicators = extract_iocs(text)

    assert indicators
    for indicator in indicators:
        assert text[indicator.start : indicator.end].lower() == indicator.value.lower()


def test_indicators_are_sorted_and_non_overlapping() -> None:
    text = "8.8.8.8 evil.example.com https://otro.example.net/x " + "f" * 40
    indicators = extract_iocs(text)

    assert [item.start for item in indicators] == sorted(item.start for item in indicators)
    for previous, current in itertools.pairwise(indicators):
        assert previous.end <= current.start


def test_repeated_values_are_reported_each_time() -> None:
    found = _by_type("8.8.8.8 aparece dos veces: 8.8.8.8")

    assert found[IoCType.IPV4] == ["8.8.8.8", "8.8.8.8"]


def test_long_url_is_skipped_by_limit() -> None:
    extractor = IocExtractor(options=ExtractionOptions(max_value_length=20))

    assert extractor.extract("https://evil.example.com/ruta/muy/larga") == []


def test_public_suffix_list_queries() -> None:
    psl = PublicSuffixList.default()

    assert psl.public_suffix("evil.co.uk") == "co.uk"
    assert psl.registered_domain("evil.co.uk") == "evil.co.uk"
    assert psl.registered_domain("a.b.example.com") == "example.com"
    assert psl.registered_domain("co.uk") is None
    assert psl.registered_domain("fichero.unknownext") is None
    assert psl.is_public_suffix("co.uk") is True
    assert psl.registered_domain("www.ck") == "www.ck"


def test_custom_public_suffix_rules() -> None:
    psl = PublicSuffixList(["local", "!www.internal", "*.corp"])

    assert psl.registered_domain("dc01.local") == "dc01.local"
    assert psl.registered_domain("www.internal") == "www.internal"
    assert psl.registered_domain("host.team.corp") == "host.team.corp"


def test_extraction_options_validation() -> None:
    with pytest.raises(ValueError):
        ExtractionOptions(min_domain_labels=1)
    with pytest.raises(ValueError):
        ExtractionOptions(max_value_length=0)


def test_extracted_indicator_validates_range() -> None:
    with pytest.raises(ValueError):
        ExtractedIndicator(IoCType.IPV4, "8.8.8.8", 5, 5)


@given(st.text(max_size=300))
def test_extraction_is_total_and_ordered(text: str) -> None:
    indicators = IocExtractor().extract(text)

    assert all(0 <= item.start < item.end <= len(text) for item in indicators)
    assert all(item.value for item in indicators)
    assert [item.start for item in indicators] == sorted(item.start for item in indicators)
