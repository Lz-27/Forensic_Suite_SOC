"""F4-02: defang/refang reversible y compatible con el extractor."""

from __future__ import annotations

import pytest
from forensic_core.intel.defang import defang, refang
from forensic_core.intel.extractors import extract_iocs
from hypothesis import given
from hypothesis import strategies as st

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("http://evil.example.com/x", "hxxp://evil[.]example[.]com/x"),
        ("https://evil.example.com", "hxxps://evil[.]example[.]com"),
        ("ftp://files.example.com/a.txt", "fxp://files[.]example[.]com/a[.]txt"),
        ("8.8.8.8", "8[.]8[.]8[.]8"),
        ("bob@corp.example.com", "bob[at]corp[.]example[.]com"),
    ],
)
def test_defang_expected_markers(raw: str, expected: str) -> None:
    assert defang(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("hxxp://evil[.]example[.]com", "http://evil.example.com"),
        ("hxxps://evil(.)example(.)com", "https://evil.example.com"),
        ("hxxp[:]//evil[dot]example[dot]com", "http://evil.example.com"),
        ("fxp://files{.}example{.}com/a[.]txt", "ftp://files.example.com/a.txt"),
        ("bob[at]corp[.]example[.]com", "bob@corp.example.com"),
        ("HXXPS://EVIL[DOT]EXAMPLE[DOT]COM", "HTTPS://EVIL.EXAMPLE.COM"),
        ("hxxp[://]evil[.]example[.]com", "http://evil.example.com"),
    ],
)
def test_refang_variants(raw: str, expected: str) -> None:
    assert refang(raw) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "texto sin indicadores",
        "http://evil.example.com/a?b=1",
        "https://sub.evil.co.uk",
        "bob@corp.example.com",
        "2001:db8::1",
        "8.8.8.8",
    ],
)
def test_defang_is_idempotent(value: str) -> None:
    once = defang(value)
    assert defang(once) == once


@pytest.mark.parametrize(
    "value",
    [
        "hxxp://evil[.]example[.]com",
        "hxxp[:]//evil[dot]example[dot]com",
        "bob[at]corp[.]example[.]com",
    ],
)
def test_refang_is_idempotent(value: str) -> None:
    once = refang(value)
    assert refang(once) == once


def test_roundtrip_restores_clean_values() -> None:
    for value in (
        "http://evil.example.com/a?b=1",
        "https://sub.evil.co.uk/path",
        "bob@corp.example.com",
        "192.168.1.10",
        "evil.example.org",
    ):
        assert refang(defang(value)) == value


def test_refanged_text_is_extractable() -> None:
    text = "C2 en hxxps://evil[.]example[.]com/gate y correo bob[at]corp[.]example[.]com"

    indicators = extract_iocs(refang(text))

    assert [(item.type.value, item.value) for item in indicators] == [
        ("url", "https://evil.example.com/gate"),
        ("email", "bob@corp.example.com"),
    ]


@given(
    scheme=st.sampled_from(["http", "https", "ftp"]),
    labels=st.lists(st.from_regex(r"[a-z][a-z0-9-]{0,10}", fullmatch=True), min_size=2, max_size=4),
    path=st.from_regex(r"[a-z0-9/_?=-]{0,20}", fullmatch=True),
)
def test_roundtrip_property(scheme: str, labels: list[str], path: str) -> None:
    value = f"{scheme}://{'.'.join(labels)}/{path}"
    assert refang(defang(value)) == value
