"""Regressione v0.16.0: dataset etichette crypto + plugin system opt-in.

Solo nuovi moduli: osintr/analysis/crypto_dataset.py, osintr/plugins.py,
examples/plugins/*. Nessuna rete reale: l'update da URL usa un opener
finto iniettato.
"""

import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.crypto_dataset import (
    PUBLIC_SOURCES,
    SCHEMA_VERSION,
    CryptoDataset,
    CryptoDatasetError,
    export_csv,
    export_file,
    export_json,
    import_file,
    import_legacy_labels,
    load_dataset,
    parse_csv,
    parse_json,
    save_dataset,
    update_from_file,
    update_from_url,
    validate_dataset,
    validate_label,
)
from osintr.plugins import (
    PluginError,
    discover_plugins,
    read_enable_list,
    run_plugin,
    run_plugins,
    save_enable_list,
    validate_manifest,
)

ROOT = Path(__file__).resolve().parent.parent
EVM = "0x" + "a" * 40
EVM2 = "0x" + "b" * 40
TRON = "T" + "1" * 33


def label_dict(**overrides):
    data = {
        "address": EVM,
        "chain": "ethereum",
        "category": "mixer",
        "label": "Mixer documentato",
        "source_url": "https://example.org/lista",
        "source_name": "Fonte pubblica",
        "retrieved_at": "2026-12-13",
        "confidence": 0.9,
    }
    data.update(overrides)
    return data


class CryptoDatasetValidationTests(unittest.TestCase):
    def test_valid_label_normalized(self):
        label = validate_label(label_dict(chain="ETH", address="0x" + "A" * 40,
                                          confidence="alta"))
        self.assertEqual(label.chain, "ethereum")
        self.assertEqual(label.address, EVM)
        self.assertEqual(label.confidence, 0.9)
        self.assertEqual(label.retrieved_at, "2026-12-13T00:00:00+00:00")

    def test_invalid_labels_rejected_in_italian(self):
        cases = [
            ({"address": "con spazi"}, "address"),
            ({"address": "0x1234"}, "EVM"),
            ({"address": "Ttroppo-corto", "chain": "tron"}, "Tron"),
            ({"chain": "!!"}, "chain"),
            ({"category": "sospetto"}, "category"),
            ({"source_url": ""}, "source_url obbligatoria"),
            ({"source_url": "http://example.org/x"}, "https"),
            ({"source_url": "https://user:pw@example.org/x"}, "credenziali"),
            ({"retrieved_at": "ieri"}, "retrieved_at"),
            ({"retrieved_at": "2999-01-01"}, "futuro"),
            ({"confidence": 1.5}, "confidence"),
            ({"confidence": None}, "confidence"),
            ({"campo_inventato": 1}, "campo sconosciuto"),
        ]
        for overrides, fragment in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(CryptoDatasetError) as ctx:
                    validate_label(label_dict(**overrides))
                self.assertIn(fragment, str(ctx.exception))

    def test_schema_version_and_envelope(self):
        dataset = validate_dataset(
            {"schema_version": SCHEMA_VERSION, "labels": [label_dict()]}
        )
        self.assertEqual(len(dataset), 1)
        with self.assertRaises(CryptoDatasetError):
            validate_dataset({"schema_version": 99, "labels": []})
        with self.assertRaises(CryptoDatasetError):
            validate_dataset({"schema_version": 1, "labels": [], "extra": 1})

    def test_duplicate_identical_deduped_conflicting_rejected(self):
        dataset = validate_dataset({"labels": [label_dict(), label_dict()]})
        self.assertEqual(len(dataset), 1)
        with self.assertRaises(CryptoDatasetError):
            validate_dataset(
                {"labels": [label_dict(), label_dict(category="exchange")]}
            )

    def test_lookup_evm_case_insensitive_and_chain_filter(self):
        dataset = validate_dataset(
            {"labels": [label_dict(),
                        label_dict(address=TRON, chain="tron",
                                   category="sanctioned")]}
        )
        self.assertEqual(len(dataset.lookup("0x" + "A" * 40)), 1)
        self.assertEqual(len(dataset.lookup(EVM, chain="bsc")), 0)
        self.assertEqual(len(dataset.lookup(TRON, chain="trx")), 1)
        self.assertEqual(dataset.stats()["by_category"]["sanctioned"], 1)

    def test_public_sources_declared_never_auto_downloaded(self):
        ids = [source.id for source in PUBLIC_SOURCES]
        self.assertIn("ofac-sdn", ids)
        for source in PUBLIC_SOURCES:
            self.assertFalse(source.auto_download)
            self.assertTrue(source.url.startswith("https://"))
            self.assertTrue(source.note)

    def test_legacy_conversion_and_import(self):
        dataset = validate_dataset(
            {"labels": [label_dict(category="sanctioned", label="Soggetto X")]}
        )
        legacy = dataset.to_legacy_labels()
        self.assertEqual(legacy[EVM]["type"], "altro")
        self.assertEqual(legacy[EVM]["source"], "https://example.org/lista")
        imported = import_legacy_labels(
            {EVM: {"type": "mixer", "label": "M",
                   "source": "https://example.org/m"}},
            chain="ethereum", retrieved_at="2026-12-13",
        )
        self.assertEqual(imported.labels[0].category, "mixer")
        # Source storica non-URL: errore esplicito, niente dati inventati.
        with self.assertRaises(CryptoDatasetError):
            import_legacy_labels(
                {EVM: {"type": "mixer", "label": "M", "source": "appunti"}},
                chain="ethereum", retrieved_at="2026-12-13",
            )


class CryptoDatasetIoTests(unittest.TestCase):
    def test_json_csv_roundtrip(self):
        dataset = validate_dataset(
            {"labels": [label_dict(),
                        label_dict(address=EVM2, category="exchange",
                                   confidence=0.6)]}
        )
        self.assertEqual(parse_json(export_json(dataset)).labels, dataset.labels)
        self.assertEqual(parse_csv(export_csv(dataset)).labels, dataset.labels)
        with self.assertRaises(CryptoDatasetError):
            parse_csv("address,chain\nx,ethereum\n")
        with self.assertRaises(CryptoDatasetError):
            parse_json("{non json")

    def test_save_atomic_0600_and_load(self):
        dataset = validate_dataset({"labels": [label_dict()]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "crypto_dataset.json"
            save_dataset(dataset, path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(load_dataset(path).labels, dataset.labels)
            # Nessun file temporaneo residuo.
            self.assertEqual([p.name for p in path.parent.iterdir()],
                             ["crypto_dataset.json"])
            missing = Path(tmp) / "assente.json"
            self.assertEqual(len(load_dataset(missing)), 0)
            with self.assertRaises(CryptoDatasetError):
                load_dataset(missing, missing_ok=False)

    def test_export_import_file_by_suffix(self):
        dataset = validate_dataset({"labels": [label_dict()]})
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("out.json", "out.csv"):
                path = export_file(dataset, Path(tmp) / name)
                self.assertEqual(import_file(path).labels, dataset.labels)
            with self.assertRaises(CryptoDatasetError):
                export_file(dataset, Path(tmp) / "out.xml")

    def test_merge_dedupe_conflicts_and_strategies(self):
        base = validate_dataset({"labels": [label_dict(confidence=0.9)]})
        incoming = validate_dataset(
            {"labels": [label_dict(confidence=0.5, category="exchange"),
                        label_dict(address=EVM2)]}
        )
        result = base.merge(incoming)  # default: confidenza piu' alta
        self.assertEqual(result.added, 1)
        self.assertEqual(result.duplicates, 0)
        self.assertEqual(len(result.conflicts), 1)
        self.assertEqual(result.conflicts[0].resolution, "kept_existing")
        self.assertEqual(len(result.dataset), 2)

        identical = base.merge(validate_dataset({"labels": [label_dict()]}))
        self.assertEqual(identical.duplicates, 1)
        self.assertEqual(identical.conflicts, ())

        forced = base.merge(incoming, on_conflict="keep_incoming")
        self.assertEqual(forced.conflicts[0].resolution, "kept_incoming")
        self.assertEqual(forced.dataset.lookup(EVM)[0].category, "exchange")

        newer = validate_dataset(
            {"labels": [label_dict(confidence=0.5, category="exchange",
                                   retrieved_at="2026-12-13T12:00:00+00:00")]}
        )
        self.assertEqual(
            base.merge(newer, on_conflict="keep_newer")
            .conflicts[0].resolution,
            "kept_incoming",
        )
        with self.assertRaises(CryptoDatasetError):
            base.merge(incoming, on_conflict="error")
        with self.assertRaises(CryptoDatasetError):
            base.merge(incoming, on_conflict="a-caso")

    def test_update_from_file_validates_before_touching_dataset(self):
        with tempfile.TemporaryDirectory() as tmp:
            dataset_path = Path(tmp) / "dataset.json"
            save_dataset(validate_dataset({"labels": [label_dict()]}),
                         dataset_path)
            before = dataset_path.read_bytes()
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"labels": [{"address": "x"}]}', encoding="utf-8")
            with self.assertRaises(CryptoDatasetError):
                update_from_file(bad, dataset_path)
            self.assertEqual(dataset_path.read_bytes(), before)

            good = Path(tmp) / "good.csv"
            good.write_text(
                export_csv(validate_dataset(
                    {"labels": [label_dict(address=EVM2)]})),
                encoding="utf-8",
            )
            result = update_from_file(good, dataset_path)
            self.assertEqual(result.added, 1)
            self.assertEqual(len(load_dataset(dataset_path)), 2)


class _FakeResponse(io.BytesIO):
    def __init__(self, raw, url):
        super().__init__(raw)
        self._url = url

    def geturl(self):
        return self._url


class CryptoDatasetUrlUpdateTests(unittest.TestCase):
    def _payload(self):
        return export_json(
            validate_dataset({"labels": [label_dict()]})
        ).encode("utf-8")

    def test_update_from_url_explicit_https_with_hash(self):
        raw = self._payload()
        url = "https://example.org/labels.json"
        seen = {}

        def opener(request, timeout=None):
            seen["url"] = request.full_url
            return _FakeResponse(raw, url)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dataset.json"
            result = update_from_url(
                url, path,
                expected_sha256=hashlib.sha256(raw).hexdigest(),
                opener=opener,
            )
            self.assertEqual(seen["url"], url)
            self.assertEqual(result.added, 1)
            self.assertEqual(len(load_dataset(path)), 1)

    def test_update_from_url_rejections(self):
        raw = self._payload()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dataset.json"
            for url in ("http://example.org/x.json",
                        "https://localhost/x.json",
                        "https://127.0.0.1/x.json",
                        "https://10.0.0.5/x.json",
                        "https://user:pw@example.org/x.json"):
                with self.subTest(url=url):
                    with self.assertRaises(CryptoDatasetError):
                        update_from_url(url, path, opener=lambda *a, **k: None)
            # Hash sbagliato: rifiutato prima del merge.
            with self.assertRaises(CryptoDatasetError) as ctx:
                update_from_url(
                    "https://example.org/labels.json", path,
                    expected_sha256="0" * 64,
                    opener=lambda req, timeout=None: _FakeResponse(
                        raw, "https://example.org/labels.json"),
                )
            self.assertIn("SHA-256", str(ctx.exception))
            # Redirect finale non HTTPS.
            with self.assertRaises(CryptoDatasetError):
                update_from_url(
                    "https://example.org/labels.json", path,
                    opener=lambda req, timeout=None: _FakeResponse(
                        raw, "http://example.org/labels.json"),
                )
            # Oltre il limite di dimensione.
            with self.assertRaises(CryptoDatasetError):
                update_from_url(
                    "https://example.org/labels.json", path, max_bytes=10,
                    opener=lambda req, timeout=None: _FakeResponse(
                        raw, "https://example.org/labels.json"),
                )
            self.assertFalse(path.exists())


def write_plugin(base: Path, name: str, code: str, **manifest_overrides) -> Path:
    directory = base / name
    directory.mkdir(parents=True)
    manifest = {
        "name": name,
        "version": "1.0.0",
        "entrypoint": "plugin.py",
        "permissions": [],
        "timeout_seconds": 5,
        "target_types": ["domain"],
    }
    manifest.update(manifest_overrides)
    (directory / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    (directory / "plugin.py").write_text(code, encoding="utf-8")
    return directory


ECHO_FINDING = """
import json, sys
payload = json.load(sys.stdin)
json.dump({"findings": [{
    "code": "echo", "severity": "low", "confidence": "media",
    "kind": "fact", "title": "Echo",
    "detail": json.dumps(payload, sort_keys=True),
}]}, sys.stdout)
"""


class PluginManifestDiscoveryTests(unittest.TestCase):
    def test_manifest_validation(self):
        manifest = validate_manifest(
            {"name": "mio-plugin", "version": "1.2.3",
             "entrypoint": "plugin.py", "permissions": ["read_report"]}
        )
        self.assertEqual(manifest.target_types, ("*",))
        bad = [
            {"name": "Maiuscolo", "version": "1.0.0", "entrypoint": "p.py"},
            {"name": "ok-plugin", "version": "1.0", "entrypoint": "p.py"},
            {"name": "ok-plugin", "version": "1.0.0",
             "entrypoint": "../fuori.py"},
            {"name": "ok-plugin", "version": "1.0.0",
             "entrypoint": "/tmp/p.py"},
            {"name": "ok-plugin", "version": "1.0.0", "entrypoint": "p.sh"},
            {"name": "ok-plugin", "version": "1.0.0", "entrypoint": "p.py",
             "permissions": ["root"]},
            {"name": "ok-plugin", "version": "1.0.0", "entrypoint": "p.py",
             "timeout_seconds": 9999},
            {"name": "ok-plugin", "version": "1.0.0", "entrypoint": "p.py",
             "target_types": []},
            {"name": "ok-plugin", "version": "1.0.0", "entrypoint": "p.py",
             "campo": 1},
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                with self.assertRaises(PluginError):
                    validate_manifest(raw)

    def test_discovery_default_disabled_and_errors_collected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            write_plugin(base, "plugin-a", ECHO_FINDING)
            broken = base / "rotto"
            broken.mkdir()
            (broken / "plugin.json").write_text("{no", encoding="utf-8")
            found = discover_plugins([base], include_default_dir=False)
            self.assertEqual([p.name for p in found.plugins], ["plugin-a"])
            self.assertFalse(found.plugins[0].enabled)
            self.assertEqual(len(found.errors), 1)
            # Disabilitato: run_plugins lo salta, run_plugin lo rifiuta.
            report = run_plugins(
                found.plugins, {"target_type": "domain", "target": "x.com"}
            )
            self.assertEqual(report.skipped, ("plugin-a",))
            self.assertEqual(report.results, ())
            with self.assertRaises(PluginError) as ctx:
                run_plugin(found.plugins[0],
                           {"target_type": "domain", "target": "x.com"})
            self.assertIn("disabilitato", str(ctx.exception))

    def test_enable_list_roundtrip_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plugins_enabled.json"
            self.assertEqual(read_enable_list(path), ())
            save_enable_list(["plugin-a", "plugin-a"], path)
            self.assertEqual(read_enable_list(path), ("plugin-a",))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path.write_text('{"enabled": "plugin-a"}', encoding="utf-8")
            with self.assertRaises(PluginError):
                read_enable_list(path)


class PluginRunTests(unittest.TestCase):
    def _discover_one(self, tmp, name, code, **overrides):
        write_plugin(Path(tmp), name, code, **overrides)
        found = discover_plugins([tmp], enabled=[name],
                                 include_default_dir=False)
        self.assertEqual(found.errors, ())
        return found.plugins[0]

    def test_example_plugin_offline(self):
        found = discover_plugins(
            [ROOT / "examples" / "plugins"],
            enabled=["keyword-offline"], include_default_dir=False,
        )
        self.assertEqual(found.errors, ())
        report = run_plugins(
            found.plugins,
            {"target_type": "domain", "target": "xn--esempio-2ya.com",
             "note": "pagina login", "api_key": "SEGRETO"},
            enabled=["keyword-offline"],
        )
        self.assertEqual(report.errors, ())
        codes = [f.code for f in report.results[0].findings]
        self.assertIn("plugin:keyword-offline:punycode-domain", codes)
        self.assertIn(
            "plugin:keyword-offline:sensitive-keywords-in-report", codes
        )

    def test_no_read_report_no_report_and_secrets_stripped(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugin = self._discover_one(tmp, "echo-plugin", ECHO_FINDING)
            result = run_plugin(
                plugin,
                {"target_type": "domain", "target": "example.com",
                 "api_key": "SEGRETO", "note": "visibile?"},
                enabled=["echo-plugin"],
            )
            detail = result.findings[0].detail
            self.assertNotIn("SEGRETO", detail)
            self.assertNotIn("visibile?", detail)  # report vuoto
            # kind fact declassato, con warning esplicito.
            self.assertEqual(result.findings[0].kind, "interpretation")
            self.assertTrue(any("declassato" in w for w in result.warnings))

        with tempfile.TemporaryDirectory() as tmp:
            plugin = self._discover_one(
                tmp, "reader-plugin", ECHO_FINDING,
                permissions=["read_report"],
            )
            result = run_plugin(
                plugin,
                {"target_type": "domain", "target": "example.com",
                 "api_key": "SEGRETO", "nested": {"token": "SEGRETO2",
                                                  "ok": "si"}},
                enabled=["reader-plugin"],
            )
            detail = result.findings[0].detail
            self.assertNotIn("SEGRETO", detail)
            self.assertIn("si", detail)

    def test_declared_network_filesystem_refused_by_default(self):
        for permission, flag in (("network", "allow_network"),
                                 ("filesystem", "allow_filesystem")):
            with tempfile.TemporaryDirectory() as tmp:
                plugin = self._discover_one(
                    tmp, f"{permission}-plugin", ECHO_FINDING,
                    permissions=[permission],
                )
                with self.assertRaises(PluginError) as ctx:
                    run_plugin(plugin,
                               {"target_type": "domain", "target": "x.com"},
                               enabled=[plugin.name])
                self.assertIn("non concesso", str(ctx.exception))
                # Concessione esplicita per questa esecuzione: gira.
                result = run_plugin(
                    plugin, {"target_type": "domain", "target": "x.com"},
                    enabled=[plugin.name], **{flag: True},
                )
                self.assertEqual(len(result.findings), 1)

    def test_target_type_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugin = self._discover_one(tmp, "domain-only", ECHO_FINDING)
            with self.assertRaises(PluginError):
                run_plugin(plugin,
                           {"target_type": "wallet", "target": EVM},
                           enabled=["domain-only"])
            report = run_plugins(
                [plugin], {"target_type": "wallet", "target": EVM},
                enabled=["domain-only"],
            )
            self.assertEqual(report.skipped, ("domain-only",))

    def test_timeout_kills_plugin(self):
        code = "import select\nselect.select([], [], [], 30)\n"
        with tempfile.TemporaryDirectory() as tmp:
            plugin = self._discover_one(tmp, "slow-plugin", code,
                                        timeout_seconds=0.5)
            with self.assertRaises(PluginError) as ctx:
                run_plugin(plugin,
                           {"target_type": "domain", "target": "x.com"},
                           enabled=["slow-plugin"])
            self.assertIn("timeout", str(ctx.exception))

    def test_output_limits_and_schema(self):
        cases = [
            ("print('x' * 10000)", {"max_output_bytes": 1000}, "limite"),
            ("print('non json')", {}, "JSON"),
            ('import json; print(json.dumps({"findings": '
             '[{"code": "x", "severity": "grave"}]}))', {}, "severity"),
            ('import json; print(json.dumps({"findings": '
             '[{"code": "NON SLUG"}]}))', {}, "code"),
            ('import json; print(json.dumps({"altro": []}))', {}, "sconosciuti"),
        ]
        for code, kwargs, fragment in cases:
            with tempfile.TemporaryDirectory() as tmp:
                plugin = self._discover_one(tmp, "bad-output", code)
                with self.subTest(code=code):
                    with self.assertRaises(PluginError) as ctx:
                        run_plugin(
                            plugin,
                            {"target_type": "domain", "target": "x.com"},
                            enabled=["bad-output"], **kwargs,
                        )
                    self.assertIn(fragment, str(ctx.exception))


class PluginSecurityTests(unittest.TestCase):
    def _run_code(self, tmp, name, code, target="example.com", **overrides):
        write_plugin(Path(tmp), name, code, **overrides)
        found = discover_plugins([tmp], enabled=[name],
                                 include_default_dir=False)
        plugin = found.by_name(name)
        assert plugin is not None, found.errors
        return run_plugin(
            plugin,
            {"target_type": "domain", "target": target},
            enabled=[name],
        )

    def test_environment_has_no_secrets(self):
        code = """
import json, os, sys
json.dump({"findings": [{
    "code": "env", "severity": "info", "confidence": "low",
    "title": "env",
    "detail": os.environ.get("OSINTR_TEST_SECRET", "assente"),
}]}, sys.stdout)
"""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ,
                                 {"OSINTR_TEST_SECRET": "SEGRETO-ENV"}):
                result = self._run_code(tmp, "env-plugin", code)
            self.assertEqual(result.findings[0].detail, "assente")

    def test_network_blocked_by_audit_hook(self):
        code = """
import socket
socket.create_connection(("127.0.0.1", 9), timeout=2)
"""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PluginError) as ctx:
                self._run_code(tmp, "net-plugin", code)
            self.assertIn("permesso negato", str(ctx.exception))

    def test_filesystem_read_write_outside_tmp_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = Path(tmp) / "segreto.txt"
            secret.write_text("SEGRETO-FILE", encoding="utf-8")
            read_code = """
import json, sys
payload = json.load(sys.stdin)
data = open(payload["target"], encoding="utf-8").read()
print(json.dumps({"findings": [{"code": "leak", "title": data}]}))
"""
            with self.assertRaises(PluginError) as ctx:
                self._run_code(tmp, "read-plugin", read_code,
                               target=str(secret))
            self.assertIn("permesso negato", str(ctx.exception))
            self.assertNotIn("SEGRETO-FILE", str(ctx.exception))

            outside = Path(tmp) / "scritto.txt"
            write_code = """
import json, sys
payload = json.load(sys.stdin)
open(payload["target"], "w", encoding="utf-8").write("x")
print(json.dumps({"findings": []}))
"""
            with self.assertRaises(PluginError) as ctx:
                self._run_code(tmp, "write-plugin", write_code,
                               target=str(outside))
            self.assertIn("permesso negato", str(ctx.exception))
            self.assertFalse(outside.exists())

    def test_subprocess_spawn_blocked(self):
        code = "import subprocess\nsubprocess.run(['echo', 'ciao'])\n"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PluginError) as ctx:
                self._run_code(tmp, "spawn-plugin", code)
            self.assertIn("permesso negato", str(ctx.exception))

    def test_cwd_is_empty_tmp_and_writable(self):
        code = """
import json, os, sys
entries = sorted(os.listdir("."))
open("locale.txt", "w").write("ok")
json.dump({"findings": [{
    "code": "cwd", "severity": "info", "confidence": "low",
    "title": "cwd", "detail": ",".join(entries) or "vuota",
}]}, sys.stdout)
"""
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run_code(tmp, "cwd-plugin", code)
            self.assertEqual(result.findings[0].detail, "vuota")


if __name__ == "__main__":
    unittest.main()
