"""F4-04: lectores GeoIP/ASN offline y contrato del registro."""

from __future__ import annotations

from dataclasses import dataclass

import pytest
from forensic_core.intel.geoip import GeoIpDatabase, GeoIpRecord

pytestmark = pytest.mark.unit


@dataclass
class _Named:
    name: str | None = None
    iso_code: str | None = None


@dataclass
class _Location:
    latitude: float | None = None
    longitude: float | None = None


@dataclass
class _Traits:
    network: object = None


@dataclass
class _CityResponse:
    country: _Named
    city: _Named
    location: _Location
    traits: _Traits


@dataclass
class _AsnResponse:
    autonomous_system_number: int | None = None
    autonomous_system_organization: str | None = None
    network: object = None


class _CityReader:
    def __init__(self, response: _CityResponse | Exception) -> None:
        self._response = response
        self.calls: list[str] = []

    def city(self, value: str) -> _CityResponse:
        self.calls.append(value)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response

    def close(self) -> None:
        self.calls.append("closed")


class _AsnReader:
    def __init__(self, response: _AsnResponse | Exception) -> None:
        self._response = response

    def asn(self, value: str) -> _AsnResponse:
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


def _city_response() -> _CityResponse:
    import ipaddress

    return _CityResponse(
        country=_Named(name="United States", iso_code="US"),
        city=_Named(name="Mountain View"),
        location=_Location(latitude=37.4, longitude=-122.1),
        traits=_Traits(network=ipaddress.ip_network("8.8.8.0/24")),
    )


def test_record_normalizes_ip_and_validates_ranges() -> None:
    record = GeoIpRecord(ip="2001:0db8::1", country="ES", asn=64500)

    assert record.ip == "2001:db8::1"
    assert record.is_empty is False
    assert GeoIpRecord(ip="10.0.0.1").is_empty is True
    with pytest.raises(ValueError):
        GeoIpRecord(ip="no-es-ip")
    with pytest.raises(ValueError):
        GeoIpRecord(ip="8.8.8.8", latitude=100.0)
    with pytest.raises(ValueError):
        GeoIpRecord(ip="8.8.8.8", asn=-1)


def test_lookup_merges_city_and_asn_readers() -> None:
    city = _CityReader(_city_response())
    asn = _AsnReader(_AsnResponse(15169, "GOOGLE", "8.8.8.0/24"))
    database = GeoIpDatabase(city_reader=city, asn_reader=asn)

    record = database.lookup("8.8.8.8")

    assert record is not None
    assert record.country == "US"
    assert record.country_name == "United States"
    assert record.city == "Mountain View"
    assert record.latitude == pytest.approx(37.4)
    assert record.asn == 15169
    assert record.asn_org == "GOOGLE"
    assert record.network == "8.8.8.0/24"
    assert record.source == "mmdb"
    assert record.to_scoring_signals() == {
        "asn": 15169,
        "asn_org": "GOOGLE",
        "country": "US",
    }


def test_lookup_skips_private_and_unavailable_database() -> None:
    database = GeoIpDatabase(city_reader=_CityReader(_city_response()))

    assert database.lookup("10.0.0.5") is None
    assert database.lookup("10.0.0.5", allow_private=True) is not None
    assert GeoIpDatabase().lookup("8.8.8.8") is None
    assert GeoIpDatabase().available is False


def test_lookup_returns_none_when_reader_has_no_data() -> None:
    database = GeoIpDatabase(
        city_reader=_CityReader(LookupError("not found")),
        asn_reader=_AsnReader(LookupError("not found")),
    )

    assert database.lookup("8.8.8.8") is None


def test_close_releases_readers() -> None:
    reader = _CityReader(_city_response())
    database = GeoIpDatabase(city_reader=reader)

    database.close()

    assert database.available is False
    assert "closed" in reader.calls


def test_open_requires_existing_files(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        GeoIpDatabase.open(city_path=tmp_path / "missing.mmdb")
    assert GeoIpDatabase.open().available is False
