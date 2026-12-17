"""Runner de migraciones: baseline, adopción legada, backup, dry-run y drift."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest
from forensic_core.storage.migrations import (
    MigrationChecksumError,
    MigrationError,
    MigrationRunner,
)

pytestmark = pytest.mark.integration


def _runner(
    db: Path,
    migrations_dir: Path,
    backup_dir: Path | None = None,
) -> MigrationRunner:
    return MigrationRunner(
        db,
        migrations_dir=migrations_dir,
        backup_dir=backup_dir or db.parent / "backup",
    )


def _tables(db: Path) -> set[str]:
    conn = sqlite3.connect(str(db))
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    finally:
        conn.close()
    return {row[0] for row in rows}


def _legacy_database(db: Path) -> None:
    from app.repositories.database import SCHEMA_SQL

    conn = sqlite3.connect(str(db))
    try:
        conn.executescript(SCHEMA_SQL)
        conn.execute("INSERT INTO roles (nombre, permisos) VALUES ('Administrador', '{}')")
        conn.execute(
            """
            INSERT INTO usuarios (username, password_hash, salt, rol_id, activo)
            VALUES ('legacy-user', 'hash', 'salt', 1, 1)
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_fresh_database_applies_baseline(tmp_path: Path, migrations_dir: Path) -> None:
    db = tmp_path / "fresh.db"
    runner = _runner(db, migrations_dir)
    report = runner.migrate()

    expected = [migration.version for migration in runner.discover()]
    assert [item.version for item in report.applied] == expected
    assert expected == [1, 2, 3, 4, 5, 6]
    assert report.integrity_ok is True
    assert report.backup_path is None
    assert report.pending_before[0].version == 1
    assert {
        "usuarios",
        "eventos_alertas",
        "password_history",
        "security_events",
        "cases",
        "events",
        "alerts",
        "findings",
        "audit_log",
        "schema_migrations",
    } <= _tables(db)
    assert runner.status().is_up_to_date


def test_rerun_is_idempotent(tmp_path: Path, migrations_dir: Path) -> None:
    db = tmp_path / "idempotent.db"
    runner = _runner(db, migrations_dir)
    runner.migrate()
    second = runner.migrate()
    assert second.applied == []
    assert second.backup_path is None
    assert runner.status().is_up_to_date


def test_legacy_database_is_adopted_without_data_loss(tmp_path: Path, migrations_dir: Path) -> None:
    db = tmp_path / "legacy.db"
    backup_dir = tmp_path / "backups"
    _legacy_database(db)

    report = _runner(db, migrations_dir, backup_dir).migrate()
    assert report.applied[0].version == 1
    assert report.backup_path is not None and report.backup_path.is_file()
    assert report.integrity_ok is True

    conn = sqlite3.connect(str(db))
    try:
        username = conn.execute(
            "SELECT username FROM usuarios WHERE username='legacy-user'"
        ).fetchone()
        row = conn.execute(
            "SELECT version, checksum FROM schema_migrations WHERE version=1"
        ).fetchone()
    finally:
        conn.close()
    assert username == ("legacy-user",)
    assert row is not None
    assert len(row[1]) == 64


def test_dry_run_does_not_touch_source(tmp_path: Path, migrations_dir: Path) -> None:
    db = tmp_path / "legacy-dry.db"
    _legacy_database(db)
    before = hashlib.sha256(db.read_bytes()).hexdigest()

    report = _runner(db, migrations_dir).migrate(dry_run=True)

    after = hashlib.sha256(db.read_bytes()).hexdigest()
    assert before == after
    assert report.dry_run is True
    expected = [migration.version for migration in _runner(db, migrations_dir).discover()]
    assert [item.version for item in report.applied] == expected
    assert "schema_migrations" not in _tables(db)


def test_checksum_drift_is_detected(tmp_path: Path, migrations_dir: Path) -> None:
    db = tmp_path / "drift.db"
    runner = _runner(db, migrations_dir)
    runner.migrate()

    baseline = migrations_dir / "0001_baseline.sql"
    baseline.write_text(baseline.read_text(encoding="utf-8") + "\n-- drift\n", encoding="utf-8")

    status = runner.status()
    assert len(status.checksum_errors) == 1
    assert status.checksum_errors[0].actual != status.checksum_errors[0].expected
    with pytest.raises(MigrationChecksumError):
        runner.migrate()


def test_missing_applied_migration_is_detected(tmp_path: Path, migrations_dir: Path) -> None:
    (migrations_dir / "0007_marker.sql").write_text(
        "CREATE TABLE marker (id INTEGER PRIMARY KEY);\n", encoding="utf-8"
    )
    db = tmp_path / "missing.db"
    runner = _runner(db, migrations_dir)
    runner.migrate()
    (migrations_dir / "0001_baseline.sql").unlink()

    status = runner.status()
    assert status.checksum_errors[0].actual == "missing"
    with pytest.raises(MigrationError):
        runner.migrate()


def test_transaction_control_in_migration_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "migrations"
    directory.mkdir()
    (directory / "0001_bad.sql").write_text(
        "BEGIN;\nCREATE TABLE bad (id INTEGER);\nCOMMIT;\n", encoding="utf-8"
    )
    with pytest.raises(MigrationError, match="control de transacciones"):
        _runner(tmp_path / "bad.db", directory).migrate()


def test_invalid_migration_filename_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "migrations"
    directory.mkdir()
    (directory / "0001-Bad.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(MigrationError, match="Nombre de migración inválido"):
        _runner(tmp_path / "bad-name.db", directory).migrate()


def test_empty_migrations_directory_is_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "migrations"
    directory.mkdir()
    with pytest.raises(MigrationError, match="No hay migraciones"):
        _runner(tmp_path / "empty.db", directory).migrate()
