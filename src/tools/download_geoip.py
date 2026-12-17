"""Descarga opt-in de bases GeoLite2 para uso offline (F4-04).

El núcleo nunca descarga nada por sí solo. Este script se ejecuta a mano con
una clave de licencia de MaxMind y deja los ``.mmdb`` en ``resources/geoip``.

Uso::

    python tools/download_geoip.py --check
    MAXMIND_LICENSE_KEY=... python tools/download_geoip.py
    python tools/download_geoip.py --edition GeoLite2-ASN --dest resources/geoip
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DEST = ROOT / "resources" / "geoip"
DOWNLOAD_URL = "https://download.maxmind.com/app/geoip_download"
EDITIONS = {
    "GeoLite2-City": "GeoLite2-City.mmdb",
    "GeoLite2-ASN": "GeoLite2-ASN.mmdb",
}

Opener = Callable[[str], BinaryIO]


@dataclass(frozen=True, slots=True)
class DownloadResult:
    edition: str
    path: Path
    size: int

    def to_dict(self) -> dict[str, object]:
        return {"edition": self.edition, "path": str(self.path), "size": self.size}


def build_url(edition: str, license_key: str) -> str:
    if edition not in EDITIONS:
        raise ValueError(f"Edición no soportada: {edition}")
    if not license_key.strip():
        raise ValueError("Falta la clave de licencia de MaxMind.")
    return f"{DOWNLOAD_URL}?edition_id={edition}&license_key={license_key}&suffix=tar.gz"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Descarga bases GeoLite2 (requiere clave de MaxMind)."
    )
    parser.add_argument(
        "--edition",
        action="append",
        choices=sorted(EDITIONS),
        help="Edición a descargar; repetible (por defecto City y ASN).",
    )
    parser.add_argument(
        "--dest",
        type=Path,
        default=DEFAULT_DEST,
        help="Directorio destino de los .mmdb.",
    )
    parser.add_argument(
        "--license-key",
        default=None,
        help="Clave MaxMind; si se omite se usa MAXMIND_LICENSE_KEY.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Timeout de descarga en segundos.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Solo comprueba qué bases hay instaladas.",
    )
    return parser


def installed(dest: Path = DEFAULT_DEST) -> dict[str, bool]:
    return {edition: (dest / name).is_file() for edition, name in EDITIONS.items()}


def safe_extract(archive: Path, destination: Path) -> list[Path]:
    """Extrae solo ficheros regulares dentro de ``destination``."""

    root = destination.resolve()
    extracted: list[Path] = []
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            target = (root / member.name).resolve()
            if root not in target.parents:
                raise ValueError(f"Ruta insegura dentro del tar: {member.name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:  # pragma: no cover - tarfile ya validó isfile()
                continue
            with source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle)
            extracted.append(target)
    return extracted


def download(
    edition: str,
    license_key: str,
    *,
    dest: Path = DEFAULT_DEST,
    timeout: float = 120.0,
    opener: Opener | None = None,
) -> DownloadResult:
    """Descarga una edición y copia su ``.mmdb`` al destino."""

    if timeout <= 0:
        raise ValueError("timeout debe ser positivo.")
    url = build_url(edition, license_key)
    dest.mkdir(parents=True, exist_ok=True)
    open_url = opener or _url_opener(timeout)

    with tempfile.TemporaryDirectory(prefix="geolite2-") as tmp:
        workdir = Path(tmp)
        archive = workdir / f"{edition}.tar.gz"
        with open_url(url) as response, archive.open("wb") as handle:
            shutil.copyfileobj(response, handle)
        extracted = safe_extract(archive, workdir)
        matches = [path for path in extracted if path.name == EDITIONS[edition]]
        if not matches:
            raise ValueError(f"El archivo descargado no contiene {EDITIONS[edition]}.")

        final = dest / EDITIONS[edition]
        shutil.copy2(matches[0], final)

    return DownloadResult(edition=edition, path=final, size=final.stat().st_size)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    status = installed(args.dest)
    if args.check:
        for edition, present in status.items():
            print(f"{edition}: {'instalada' if present else 'ausente'} ({args.dest})")
        return 0 if all(status.values()) else 1

    license_key = args.license_key or os.environ.get("MAXMIND_LICENSE_KEY", "")
    if not license_key.strip():
        parser.error("defina --license-key o MAXMIND_LICENSE_KEY")

    editions = args.edition or sorted(EDITIONS)
    for edition in editions:
        result = download(edition, license_key, dest=args.dest, timeout=args.timeout)
        print(f"{result.edition}: {result.path} ({result.size} bytes)")
    return 0


def _url_opener(timeout: float) -> Opener:
    def opener(url: str) -> BinaryIO:
        response = urllib.request.urlopen(url, timeout=timeout)
        return cast("BinaryIO", response)

    return opener


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
