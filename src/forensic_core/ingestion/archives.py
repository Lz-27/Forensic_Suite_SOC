"""Iteración segura de archivos comprimidos (F3-06).

Soporta ZIP y TAR (con compresión gzip/bzip2/xz transparente) y streams
individuales gzip/bzip2/xz. Cada miembro se copia a un *spool* acotado antes de
entregarse, de modo que el parser consumidor puede leerlo con total libertad sin
depender del orden interno del contenedor y sin cargar el archivo completo.

Guardas de seguridad:

- nombres con ``..``, rutas absolutas, unidades Windows o barras invertidas;
- enlaces simbólicos, dispositivos y FIFOs en TAR;
- entradas cifradas en ZIP;
- límites de número de entradas, tamaño por entrada, tamaño total acumulado y
  relación de compresión (protección anti *zip bomb*).
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import stat
import tarfile
import tempfile
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import IO, BinaryIO, Final, cast

__all__ = [
    "ArchiveError",
    "ArchiveLimitError",
    "ArchiveLimits",
    "ArchiveMember",
    "ArchiveSecurityError",
    "detect_archive_format",
    "iter_archive_members",
]

_ZIP_MAGIC: Final[tuple[bytes, ...]] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_GZIP_MAGIC = b"\x1f\x8b"
_BZ2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_TAR_MAGIC = b"ustar"
_COPY_CHUNK = 64 * 1024
_RATIO_CHECK_MIN_BYTES = 1024 * 1024
_ARCHIVE_SUFFIXES: Final[dict[str, str]] = {
    ".zip": "zip",
    ".tar": "tar",
    ".tgz": "tar",
    ".tbz2": "tar",
    ".txz": "tar",
    ".gz": "gzip",
    ".bz2": "bz2",
    ".xz": "xz",
}


class ArchiveError(Exception):
    """Error base al abrir o recorrer un archivo comprimido."""


class ArchiveSecurityError(ArchiveError):
    """El archivo contiene una entrada que viola las reglas de seguridad."""


class ArchiveLimitError(ArchiveError):
    """Se superó uno de los límites configurados."""


@dataclass(frozen=True)
class ArchiveLimits:
    """Límites aplicados a la expansión de un archivo comprimido."""

    max_entries: int = 1024
    max_entry_bytes: int = 512 * 1024 * 1024
    max_total_bytes: int = 2 * 1024 * 1024 * 1024
    max_compression_ratio: float = 100.0
    spool_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.max_entries < 1:
            raise ValueError("max_entries debe ser >= 1.")
        if self.max_entry_bytes < 1:
            raise ValueError("max_entry_bytes debe ser >= 1.")
        if self.max_total_bytes < self.max_entry_bytes:
            raise ValueError("max_total_bytes debe ser >= max_entry_bytes.")
        if self.max_compression_ratio < 1:
            raise ValueError("max_compression_ratio debe ser >= 1.")
        if self.spool_bytes < 1:
            raise ValueError("spool_bytes debe ser >= 1.")


@dataclass
class ArchiveMember:
    """Miembro expandido; el llamador debe cerrar ``stream``."""

    name: str
    size: int
    stream: BinaryIO


def detect_archive_format(head: bytes, name: str = "") -> str | None:
    """Detecta el contenedor por magic bytes y, si no hay, por extensión."""

    if head.startswith(_ZIP_MAGIC):
        return "zip"
    if head.startswith(_GZIP_MAGIC):
        return "tar" if _looks_like_tar_suffix(name) else "gzip"
    if head.startswith(_BZ2_MAGIC):
        return "tar" if _looks_like_tar_suffix(name) else "bz2"
    if head.startswith(_XZ_MAGIC):
        return "tar" if _looks_like_tar_suffix(name) else "xz"
    if len(head) > 265 and head[257:262] == _TAR_MAGIC:
        return "tar"
    lowered = name.casefold()
    for suffix, fmt in _ARCHIVE_SUFFIXES.items():
        if lowered.endswith(suffix):
            return fmt
    return None


def iter_archive_members(
    source: BinaryIO,
    *,
    name: str = "",
    limits: ArchiveLimits | None = None,
    format: str | None = None,
) -> Iterator[ArchiveMember]:
    """Recorre un archivo comprimido y entrega cada miembro en un spool."""

    effective = limits or ArchiveLimits()
    seekable, owned = _ensure_seekable(source)
    try:
        head = seekable.read(512)
        seekable.seek(0)
        resolved = format or detect_archive_format(head, name)
        if resolved is None:
            resolved = _detect_by_content(seekable, name)
        if resolved is None:
            raise ArchiveError(f"Formato de archivo no reconocido: {name or '<stream>'}")
        if resolved == "zip":
            yield from _iter_zip(seekable, effective)
        elif resolved == "tar":
            yield from _iter_tar(seekable, effective)
        else:
            yield from _iter_compressed_stream(seekable, resolved, name, effective)
    finally:
        if owned:
            seekable.close()


def _iter_zip(source: BinaryIO, limits: ArchiveLimits) -> Iterator[ArchiveMember]:
    total = 0
    try:
        archive = zipfile.ZipFile(source)
    except zipfile.BadZipFile as exc:
        raise ArchiveError(f"ZIP inválido: {exc}") from exc
    with archive:
        entries = [info for info in archive.infolist() if not info.is_dir()]
        if len(entries) > limits.max_entries:
            raise ArchiveLimitError(
                f"ZIP con {len(entries)} entradas supera el máximo de {limits.max_entries}."
            )
        for info in entries:
            member_name = _safe_name(info.filename)
            _reject_zip_symlink(info)
            if info.flag_bits & 0x1:
                raise ArchiveSecurityError(f"Entrada ZIP cifrada: {member_name}")
            if info.file_size > limits.max_entry_bytes:
                raise ArchiveLimitError(
                    f"Entrada {member_name} de {info.file_size} bytes supera el máximo."
                )
            _check_ratio(info.file_size, info.compress_size, member_name, limits)
            with archive.open(info) as raw:
                stream, size = _spool(raw, limits, member_name)
            total += size
            if total > limits.max_total_bytes:
                stream.close()
                raise ArchiveLimitError(
                    f"ZIP expandido supera el máximo total de {limits.max_total_bytes} bytes."
                )
            try:
                yield ArchiveMember(name=member_name, size=size, stream=stream)
            finally:
                stream.close()


def _iter_tar(source: BinaryIO, limits: ArchiveLimits) -> Iterator[ArchiveMember]:
    total = 0
    try:
        archive = tarfile.open(fileobj=source, mode="r:*")  # noqa: SIM115
    except tarfile.TarError as exc:
        raise ArchiveError(f"TAR inválido: {exc}") from exc
    with archive:
        count = 0
        for info in archive:
            if not info.isreg():
                if info.isdir():
                    continue
                _safe_name(info.name)  # valida el nombre antes de rechazar el tipo
                raise ArchiveSecurityError(f"Entrada TAR no regular ({info.type!r}): {info.name}")
            count += 1
            if count > limits.max_entries:
                raise ArchiveLimitError(f"TAR con más de {limits.max_entries} entradas.")
            member_name = _safe_name(info.name)
            if info.size > limits.max_entry_bytes:
                raise ArchiveLimitError(
                    f"Entrada {member_name} de {info.size} bytes supera el máximo."
                )
            extracted = archive.extractfile(info)
            if extracted is None:
                continue
            with extracted:
                stream, size = _spool(extracted, limits, member_name)
            total += size
            if total > limits.max_total_bytes:
                stream.close()
                raise ArchiveLimitError(
                    f"TAR expandido supera el máximo total de {limits.max_total_bytes} bytes."
                )
            try:
                yield ArchiveMember(name=member_name, size=size, stream=stream)
            finally:
                stream.close()


def _iter_compressed_stream(
    source: BinaryIO,
    fmt: str,
    name: str,
    limits: ArchiveLimits,
) -> Iterator[ArchiveMember]:
    member_name = _strip_compression_suffix(PurePosixPath(name).name if name else "contenido")
    opener: IO[bytes]
    if fmt == "gzip":
        opener = cast(IO[bytes], gzip.GzipFile(fileobj=source, mode="rb"))
    elif fmt == "bz2":
        opener = bz2.BZ2File(source, mode="rb")
    elif fmt == "xz":
        opener = lzma.LZMAFile(source, mode="rb")  # noqa: SIM115
    else:  # pragma: no cover - formato validado por el llamador
        raise ArchiveError(f"Compresión no soportada: {fmt}")
    with opener:
        stream, size = _spool(opener, limits, member_name)
    try:
        yield ArchiveMember(name=member_name, size=size, stream=stream)
    finally:
        stream.close()


def _spool(raw: IO[bytes], limits: ArchiveLimits, name: str) -> tuple[BinaryIO, int]:
    spool = tempfile.SpooledTemporaryFile(max_size=limits.spool_bytes)  # noqa: SIM115
    total = 0
    try:
        while chunk := raw.read(_COPY_CHUNK):
            total += len(chunk)
            if total > limits.max_entry_bytes:
                raise ArchiveLimitError(
                    f"Entrada {name} supera el máximo de {limits.max_entry_bytes} bytes."
                )
            spool.write(chunk)
        spool.seek(0)
    except BaseException:
        spool.close()
        raise
    return cast(BinaryIO, spool), total


def _ensure_seekable(source: BinaryIO) -> tuple[BinaryIO, bool]:
    try:
        if source.seekable():
            return source, False
    except (AttributeError, OSError):
        pass
    spool = tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024)  # noqa: SIM115
    while chunk := source.read(_COPY_CHUNK):
        spool.write(chunk)
    spool.seek(0)
    return cast(BinaryIO, spool), True


def _detect_by_content(source: BinaryIO, name: str) -> str | None:
    """Segundo intento para tar comprimido sin extensión reconocible."""

    position = source.tell()
    try:
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:*"):
            return "tar"
    except tarfile.TarError:
        return None
    finally:
        source.seek(position)


def _looks_like_tar_suffix(name: str) -> bool:
    lowered = name.casefold()
    return lowered.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz"))


def _safe_name(name: str) -> str:
    normalized = name.replace("\\", "/").strip()
    if not normalized:
        raise ArchiveSecurityError("Entrada sin nombre.")
    if normalized.startswith("/") or _has_drive(normalized):
        raise ArchiveSecurityError(f"Ruta absoluta no permitida: {name!r}")
    parts = PurePosixPath(normalized).parts
    if any(part == ".." for part in parts):
        raise ArchiveSecurityError(f"Ruta con '..' no permitida: {name!r}")
    if "\\" in name:
        raise ArchiveSecurityError(f"Ruta con barras invertidas: {name!r}")
    return normalized


def _has_drive(name: str) -> bool:
    return len(name) >= 2 and name[1] == ":" and name[0].isalpha()


def _reject_zip_symlink(info: zipfile.ZipInfo) -> None:
    mode = info.external_attr >> 16
    if mode and stat.S_ISLNK(mode):
        raise ArchiveSecurityError(f"Enlace simbólico ZIP no permitido: {info.filename}")


def _check_ratio(
    size: int,
    compressed_size: int,
    name: str,
    limits: ArchiveLimits,
) -> None:
    if (
        compressed_size > 0
        and size >= _RATIO_CHECK_MIN_BYTES
        and size / compressed_size > limits.max_compression_ratio
    ):
        raise ArchiveLimitError(
            f"Entrada {name} tiene una relación de compresión sospechosa "
            f"({size / compressed_size:.1f}:1)."
        )


def _strip_compression_suffix(name: str) -> str:
    lowered = name.casefold()
    for suffix in (".gz", ".bz2", ".xz"):
        if lowered.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)]
    return name or "contenido"
