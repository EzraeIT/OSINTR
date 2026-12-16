"""Backup/ripristino config+casi (v0.18.25), solo fixture sintetiche."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from osintr.cli_new import main_new
from osintr.config import Config
from osintr.persistence.backup import (
    BackupError,
    create_backup,
    restore_backup,
    verify_backup,
)
from osintr.persistence.cases import CaseStore, case_to_markdown

SECRET = "chiave-sintetica-non-reale-1234567890"
PASSPHRASE = "passphrase-sintetica-lunga"


class TestBackupRestore01825(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.config_dir = self.root / "config"
        self.cases_db = self.root / "cases.db"
        Config(directory=str(self.config_dir)).save(
            {
                "REPORTER_COUNTRY": "IT",
                "GEMINI_MODELS": "modello-sintetico",
                "GOOGLE_API_KEY": SECRET,
                "PREFERENZA_SINTETICA": "valore-sintetico",
            }
        )
        store = CaseStore(self.cases_db)
        store.ensure_case("CASO-SINT-1", title="Caso sintetico", notes=f"GOOGLE_API_KEY={SECRET}")
        store.add_note("CASO-SINT-1", f"nota con {SECRET}")
        store.record_event(
            "CASO-SINT-1",
            "scansione",
            "esempio.invalid",
            "dominio",
            f"summary token={SECRET}",
            "",
            {"api_key": SECRET, "verdict": "DA VERIFICARE"},
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_backup_senza_segreti_redige_casi_e_ripristina(self) -> None:
        archive = self.root / "backup.zip"
        result = create_backup(
            archive, config_dir=self.config_dir, cases_db=self.cases_db
        )
        self.assertFalse(result["chiavi_in_chiaro"])
        self.assertEqual(result["secret_config_keys_excluded"], ["GOOGLE_API_KEY"])
        self.assertGreaterEqual(result["cases_redactions"], 3)
        with zipfile.ZipFile(archive) as zf:
            self.assertNotIn("config.secrets.enc", zf.namelist())
            for name in zf.namelist():
                self.assertNotIn(SECRET.encode(), zf.read(name), name)
            manifest = json.loads(zf.read("manifest.json"))
            self.assertNotIn(SECRET, json.dumps(manifest))
        verified = verify_backup(archive)
        self.assertTrue(verified["valido"])
        self.assertEqual(verified["case_counts"]["cases"], 1)

        dest_config = self.root / "dest-config"
        dest_cases = self.root / "dest-cases.db"
        restored = restore_backup(
            archive, config_dir=dest_config, cases_db=dest_cases
        )
        self.assertNotIn(SECRET, json.dumps(restored))
        config = Config(directory=str(dest_config)).load()
        self.assertEqual(config["REPORTER_COUNTRY"], "IT")
        self.assertNotIn("GOOGLE_API_KEY", config)
        case = CaseStore(dest_cases).show_case("CASO-SINT-1")
        self.assertIsNotNone(case)
        self.assertNotIn(SECRET, json.dumps(case))

    def test_backup_con_segreti_cifrati_e_passphrase(self) -> None:
        archive = self.root / "backup-secrets.zip"
        result = create_backup(
            archive,
            config_dir=self.config_dir,
            cases_db=self.cases_db,
            include_secrets=True,
            passphrase=PASSPHRASE,
        )
        self.assertIn("GOOGLE_API_KEY", result["secret_config_keys_encrypted"])
        with zipfile.ZipFile(archive) as zf:
            for name in zf.namelist():
                self.assertNotIn(SECRET.encode(), zf.read(name), name)
        with self.assertRaises(BackupError):
            verify_backup(archive, passphrase="passphrase-sbagliata", check_secrets=True)
        checked = verify_backup(
            archive, passphrase=PASSPHRASE, check_secrets=True
        )
        self.assertTrue(checked["secrets_checked"])
        self.assertNotIn(SECRET, json.dumps(checked))

        dest_config = self.root / "dest2-config"
        dest_cases = self.root / "dest2-cases.db"
        restore_backup(
            archive,
            config_dir=dest_config,
            cases_db=dest_cases,
            passphrase=PASSPHRASE,
        )
        config = Config(directory=str(dest_config)).load()
        self.assertEqual(config["GOOGLE_API_KEY"], SECRET)
        self.assertEqual(config["PREFERENZA_SINTETICA"], "valore-sintetico")
        if os.name == "posix":
            self.assertEqual((dest_config / "config.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual(dest_cases.stat().st_mode & 0o777, 0o600)

    def test_restore_rifiuta_overwrite_e_preserva_chiavi_senza_segreti(self) -> None:
        archive = self.root / "backup.zip"
        create_backup(archive, config_dir=self.config_dir, cases_db=self.cases_db)
        with self.assertRaises(BackupError):
            restore_backup(
                archive, config_dir=self.config_dir, cases_db=self.cases_db
            )
        result = restore_backup(
            archive,
            config_dir=self.config_dir,
            cases_db=self.cases_db,
            overwrite=True,
        )
        self.assertEqual(len(result["safety_copies"]), 2)
        config = Config(directory=str(self.config_dir)).load()
        self.assertEqual(config["GOOGLE_API_KEY"], SECRET)

    def test_backup_manomesso_rifiutato(self) -> None:
        archive = self.root / "backup.zip"
        create_backup(archive, config_dir=self.config_dir, cases_db=self.cases_db)
        tampered = self.root / "tampered.zip"
        with zipfile.ZipFile(archive) as src, zipfile.ZipFile(
            tampered, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for name in src.namelist():
                data = src.read(name)
                if name == "config.public.json":
                    data = data.replace(b'"IT"', b'"ES"')
                dst.writestr(name, data)
        with self.assertRaises(BackupError):
            verify_backup(tampered)

    def test_config_corrupta_non_sovrascritta_da_backup_o_wizard(self) -> None:
        bad_dir = self.root / "bad-config"
        bad_dir.mkdir()
        bad = bad_dir / "config.json"
        bad.write_text("{non-json", encoding="utf-8")
        with self.assertRaises(BackupError):
            create_backup(
                self.root / "bad.zip", config_dir=bad_dir, cases_db=self.cases_db
            )
        out = io.StringIO()
        result = Config(directory=str(bad_dir)).run_setup_wizard(
            ask=lambda _prompt: "", out=out
        )
        self.assertEqual(result, {})
        self.assertEqual(bad.read_text(encoding="utf-8"), "{non-json")
        self.assertIn("nessuna chiave sovrascritta", out.getvalue())

    def test_report_caso_redige_chiave_nominata_e_nota_cli(self) -> None:
        case = CaseStore(self.cases_db).show_case("CASO-SINT-1")
        markdown = case_to_markdown(case or {})
        self.assertIn("GOOGLE_API_KEY=[redatto]", markdown)
        # Via CLI anche la chiave nota non etichettata nella nota sparisce.
        home = self.root / "home"
        (home / ".osintr").mkdir(parents=True)
        Config(directory=str(home / ".osintr")).save({"GOOGLE_API_KEY": SECRET})
        env = {"HOME": str(home), "OSINTR_CASES_DB": str(self.cases_db)}
        with mock.patch.dict(os.environ, env, clear=False):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main_new(["case", "show", "CASO-SINT-1", "--format", "markdown"])
            self.assertEqual(code, 0)
            self.assertNotIn(SECRET, out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main_new(["case", "export", "CASO-SINT-1", "--format", "json"])
            self.assertEqual(code, 0)
            self.assertNotIn(SECRET, out.getvalue())

    def test_cli_backup_verify_restore_senza_valori(self) -> None:
        archive = self.root / "cli-backup.zip"
        env = {"OSINTR_BACKUP_PASSPHRASE": PASSPHRASE}
        with mock.patch.dict(os.environ, env, clear=False):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main_new(
                    [
                        "backup",
                        "create",
                        str(archive),
                        "--include-secrets",
                        "--config-dir",
                        str(self.config_dir),
                        "--cases-db",
                        str(self.cases_db),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertNotIn(SECRET, out.getvalue())
            self.assertNotIn(PASSPHRASE, out.getvalue())

            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main_new(["backup", "verify", str(archive), "--check-secrets"])
            self.assertEqual(code, 0)
            self.assertNotIn(SECRET, out.getvalue())

            dest_config = self.root / "cli-config"
            dest_cases = self.root / "cli-cases.db"
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = main_new(
                    [
                        "backup",
                        "restore",
                        str(archive),
                        "--config-dir",
                        str(dest_config),
                        "--cases-db",
                        str(dest_cases),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertNotIn(SECRET, out.getvalue())
            self.assertEqual(
                Config(directory=str(dest_config)).load()["GOOGLE_API_KEY"], SECRET
            )

    def test_snapshot_tabella_without_rowid(self) -> None:
        conn = sqlite3.connect(str(self.cases_db))
        try:
            conn.execute(
                "CREATE TABLE extra_sintetica (id TEXT PRIMARY KEY, testo TEXT) WITHOUT ROWID"
            )
            conn.execute(
                "INSERT INTO extra_sintetica VALUES ('1', ?)", (f"token={SECRET}",)
            )
            conn.commit()
        finally:
            conn.close()
        archive = self.root / "without-rowid.zip"
        create_backup(archive, config_dir=self.config_dir, cases_db=self.cases_db)
        with zipfile.ZipFile(archive) as zf:
            self.assertNotIn(SECRET.encode(), zf.read("cases.db"))


if __name__ == "__main__":
    unittest.main()
