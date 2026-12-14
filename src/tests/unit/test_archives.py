"""F3-06: iteración segura de archivos comprimidos."""

from __future__ import annotations

import gzip
import io
import stat
import tarfile
import zipfile
from collections.abc import Iterator
from typing import BinaryIO

import pytest
from forensic_core.ingestion.archives import (
    ArchiveError,
    ArchiveLimitError,
    ArchiveLimits,
    ArchiveMember,
    ArchiveSecurityError,
    detect_archive_format,
    iter_archive_members,
)

pytestmark = pytest.mark.unit


def _collect(payload: bytes, **kwargs: object) -> list[tuple[str, bytes]]:  # type: ignore[arg-type]
    members: list[tuple[str, bytes]] = []
    streams: list[BinaryIO] = []
    try:
        for member in iter_archive_members(io.BytesIO(payload), **kwargs):  # type: ignore[arg-type]
            members.append((member.name, member.stream.read()))
            streams.append(member.stream)
    finally:
        for stream in streams:
            stream.close()
    return members


def _zip(payloads: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in payloads.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _zip_with_info(build) -> bytes:  # type: ignore[no-untyped-def]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        build(archive)
    return buffer.getvalue()


def _tar(build) -> bytes:  # type: ignore[no-untyped-def]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        build(archive)
    return buffer.getvalue()


# ── Detección ────────────────────────────────────────────────────────────────


def test_detect_zip_tar_and_compressed() -> None:
    assert detect_archive_format(b"PK\x03\x04resto", "x") == "zip"
    assert detect_archive_format(b"\x1f\x8b\x08", "log.gz") == "gzip"
    assert detect_archive_format(b"\x1f\x8b\x08", "backup.tar.gz") == "tar"
    assert detect_archive_format(b"BZh9", "log.bz2") == "bz2"
    assert detect_archive_format(b"\xfd7zXZ\x00", "log.xz") == "xz"
    assert detect_archive_format(b"", "x.zip") == "zip"
    assert detect_archive_format(b"texto", "x.txt") is None


# ── ZIP ──────────────────────────────────────────────────────────────────────


def test_zip_yields_members() -> None:
    payload = _zip({"a.log": b"uno", "dir/b.txt": b"dos"})

    members = _collect(payload, name="x.zip")

    assert members == [("a.log", b"uno"), ("dir/b.txt", b"dos")]


def test_zip_path_traversal_is_rejected() -> None:
    payload = _zip_with_info(lambda archive: archive.writestr("../evil.txt", b"x"))

    with pytest.raises(ArchiveSecurityError, match=r"\.\."):
        _collect(payload, name="x.zip")


def test_zip_absolute_path_is_rejected() -> None:
    payload = _zip_with_info(lambda archive: archive.writestr("/etc/passwd", b"x"))

    with pytest.raises(ArchiveSecurityError, match="absoluta"):
        _collect(payload, name="x.zip")


def test_zip_symlink_is_rejected() -> None:
    def build(archive: zipfile.ZipFile) -> None:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/passwd")

    with pytest.raises(ArchiveSecurityError, match="simbólico"):
        _collect(_zip_with_info(build), name="x.zip")


def test_zip_max_entries() -> None:
    payload = _zip({"a": b"1", "b": b"2"})

    with pytest.raises(ArchiveLimitError, match="entradas"):
        _collect(payload, name="x.zip", limits=ArchiveLimits(max_entries=1))


def test_zip_entry_size_limit() -> None:
    payload = _zip({"big.bin": b"0" * 4096})

    with pytest.raises(ArchiveLimitError, match="máximo"):
        _collect(payload, name="x.zip", limits=ArchiveLimits(max_entry_bytes=1024))


def test_zip_bomb_ratio_is_rejected() -> None:
    payload = _zip({"bomb.txt": b"\x00" * (2 * 1024 * 1024)})

    with pytest.raises(ArchiveLimitError, match="compresión"):
        _collect(payload, name="x.zip")


# ── TAR ──────────────────────────────────────────────────────────────────────


def test_tar_yields_regular_members() -> None:
    def build(archive: tarfile.TarFile) -> None:
        data = b"contenido"
        info = tarfile.TarInfo("logs/a.log")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))

    members = _collect(_tar(build), name="x.tar")

    assert members == [("logs/a.log", b"contenido")]


def test_tar_symlink_is_rejected() -> None:
    def build(archive: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)

    with pytest.raises(ArchiveSecurityError, match="no regular"):
        _collect(_tar(build), name="x.tar")


def test_tar_gzip_is_detected_by_content() -> None:
    def build(archive: tarfile.TarFile) -> None:
        data = b"hola"
        info = tarfile.TarInfo("a.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))

    payload = gzip.compress(_tar(build))

    members = _collect(payload, name="x.tar.gz")

    assert members == [("a.txt", b"hola")]


# ── Streams comprimidos ──────────────────────────────────────────────────────


def test_gzip_stream_member_name_is_stripped() -> None:
    members = _collect(gzip.compress(b"linea\n"), name="app.log.gz")

    assert members == [("app.log", b"linea\n")]


def test_bz2_stream() -> None:
    import bz2

    members = _collect(bz2.compress(b"datos"), name="app.log.bz2")

    assert members == [("app.log", b"datos")]


def test_xz_stream() -> None:
    import lzma

    members = _collect(lzma.compress(b"datos"), name="app.log.xz")

    assert members == [("app.log", b"datos")]


def test_gzip_spool_limit() -> None:
    with pytest.raises(ArchiveLimitError):
        _collect(
            gzip.compress(b"x" * 4096), name="x.gz", limits=ArchiveLimits(max_entry_bytes=1024)
        )


# ── Errores generales ────────────────────────────────────────────────────────


def test_unknown_format_raises() -> None:
    with pytest.raises(ArchiveError, match="no reconocido"):
        _collect(b"texto plano", name="x.txt")


def test_invalid_zip_raises() -> None:
    with pytest.raises(ArchiveError):
        _collect(b"PK\x03\x04 datos corruptos", name="x.zip")


def test_limits_validation() -> None:
    with pytest.raises(ValueError):
        ArchiveLimits(max_entries=0)
    with pytest.raises(ValueError):
        ArchiveLimits(max_entry_bytes=0)
    with pytest.raises(ValueError):
        ArchiveLimits(max_entry_bytes=10, max_total_bytes=5)
    with pytest.raises(ValueError):
        ArchiveLimits(max_compression_ratio=0)


def test_member_stream_is_seekable() -> None:
    streams: Iterator[ArchiveMember] = iter_archive_members(
        io.BytesIO(_zip({"a": b"abc"})), name="x.zip"
    )
    member = next(streams)
    try:
        assert member.stream.seekable()
        member.stream.seek(0)
        assert member.stream.read() == b"abc"
    finally:
        member.stream.close()
