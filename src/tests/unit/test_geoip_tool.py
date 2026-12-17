"""F4-04: descarga segura y opt-in de GeoLite2."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest
from tools.download_geoip import (
    EDITIONS,
    build_parser,
    build_url,
    download,
    installed,
    main,
    safe_extract,
)

pytestmark = pytest.mark.unit


def _tarball(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, payload in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def test_build_url_requires_known_edition_and_key() -> None:
    url = build_url("GeoLite2-City", "secret")

    assert "edition_id=GeoLite2-City" in url
    assert "license_key=secret" in url
    assert url.endswith("suffix=tar.gz")
    with pytest.raises(ValueError):
        build_url("Otra-Cosa", "secret")
    with pytest.raises(ValueError):
        build_url("GeoLite2-City", "  ")


def test_installed_reports_presence(tmp_path: Path) -> None:
    assert installed(tmp_path) == dict.fromkeys(EDITIONS, False)

    (tmp_path / EDITIONS["GeoLite2-ASN"]).write_bytes(b"db")

    assert installed(tmp_path)["GeoLite2-ASN"] is True
    assert installed(tmp_path)["GeoLite2-City"] is False


def test_safe_extract_blocks_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "evil.tar.gz"
    archive.write_bytes(_tarball({"../escape.mmdb": b"x"}))

    with pytest.raises(ValueError):
        safe_extract(archive, tmp_path / "out")
    assert not (tmp_path / "escape.mmdb").exists()


def test_safe_extract_ignores_links_and_writes_files(tmp_path: Path) -> None:
    archive = tmp_path / "db.tar.gz"
    archive.write_bytes(_tarball({"GeoLite2-City_20260101/GeoLite2-City.mmdb": b"mmdb-bytes"}))
    destination = tmp_path / "out"

    extracted = safe_extract(archive, destination)

    assert [path.name for path in extracted] == ["GeoLite2-City.mmdb"]
    assert (destination / "GeoLite2-City_20260101" / "GeoLite2-City.mmdb").read_bytes() == (
        b"mmdb-bytes"
    )


def test_download_copies_mmdb_with_injected_opener(tmp_path: Path) -> None:
    payload = _tarball({"GeoLite2-ASN_20260101/GeoLite2-ASN.mmdb": b"asn-db"})
    requested: list[str] = []

    def opener(url: str) -> io.BytesIO:
        requested.append(url)
        return io.BytesIO(payload)

    result = download("GeoLite2-ASN", "key", dest=tmp_path / "geoip", opener=opener)

    assert result.path == tmp_path / "geoip" / "GeoLite2-ASN.mmdb"
    assert result.path.read_bytes() == b"asn-db"
    assert result.size == len(b"asn-db")
    assert requested and "GeoLite2-ASN" in requested[0]


def test_download_rejects_missing_edition_and_bad_timeout(tmp_path: Path) -> None:
    payload = _tarball({"readme.txt": b"nada"})

    with pytest.raises(ValueError):
        download(
            "GeoLite2-City",
            "key",
            dest=tmp_path,
            opener=lambda url: io.BytesIO(payload),
        )
    with pytest.raises(ValueError):
        download(
            "GeoLite2-City",
            "key",
            dest=tmp_path,
            timeout=0,
            opener=lambda url: io.BytesIO(payload),
        )


def test_main_check_mode(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--check", "--dest", str(tmp_path)]) == 1
    assert "GeoLite2-City: ausente" in capsys.readouterr().out

    (tmp_path / EDITIONS["GeoLite2-City"]).write_bytes(b"a")
    (tmp_path / EDITIONS["GeoLite2-ASN"]).write_bytes(b"b")

    assert main(["--check", "--dest", str(tmp_path)]) == 0


def test_parser_defaults() -> None:
    args = build_parser().parse_args([])

    assert args.edition is None
    assert args.check is False
    assert args.timeout == 120.0
