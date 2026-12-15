"""Test offline per osintr.presets: nessuna rete, nessuna CLI."""

import copy
import unittest
from types import SimpleNamespace

from osintr.presets import (
    PRESETS,
    apply_preset_to_args,
    describe_preset,
    preset_names,
    resolve_preset,
)

EXPECTED_NAMES = [
    "crypto-company",
    "scam-domain",
    "person",
    "company",
    "wallet",
    "email",
]

EXPECTED_SETTINGS = {
    "crypto-company": {
        "pivot": True,
        "depth": 2,
        "max_targets": 25,
        "evidence_bundle": True,
        "html_network": "auto",
        "ai_explain": True,
        "ai_entities": True,
        "export_format": ["stix"],
        "external_preset": "passive",
    },
    "scam-domain": {
        "pivot": True,
        "depth": 2,
        "max_targets": 25,
        "evidence_bundle": True,
        "html_network": "auto",
        "watch_check": True,
        "ai_explain": True,
        "external_preset": "passive",
    },
    "person": {
        "pivot": True,
        "depth": 1,
        "max_targets": 15,
        "html_network": "auto",
        "ai_entities": True,
        "external_tools": ["sherlock", "maigret"],
    },
    "company": {
        "pivot": True,
        "depth": 2,
        "max_targets": 25,
        "evidence_bundle": True,
        "html_network": "auto",
        "ai_explain": True,
        "external_preset": "passive",
    },
    "wallet": {
        "pivot": True,
        "depth": 1,
        "max_targets": 15,
        "html_network": "auto",
        "ai_explain": True,
    },
    "email": {
        "pivot": True,
        "depth": 1,
        "max_targets": 15,
        "html_network": "auto",
        "ai_entities": True,
    },
}


class TestPresetCatalogo(unittest.TestCase):
    def test_nomi_preset(self):
        self.assertEqual(preset_names(), EXPECTED_NAMES)
        self.assertEqual(list(PRESETS), EXPECTED_NAMES)

    def test_ogni_preset_risolve_con_settings_attese(self):
        for name in EXPECTED_NAMES:
            with self.subTest(preset=name):
                resolution = resolve_preset(name)
                self.assertEqual(resolution["name"], name)
                self.assertEqual(
                    resolution["settings"], EXPECTED_SETTINGS[name]
                )
                self.assertEqual(
                    resolution["applied"], EXPECTED_SETTINGS[name]
                )
                self.assertEqual(resolution["overridden"], [])
                self.assertTrue(resolution["description"])
                self.assertTrue(resolution["notes"])
                self.assertTrue(
                    all(isinstance(n, str) and n for n in resolution["notes"])
                )

    def test_struttura_preset(self):
        for name, preset in PRESETS.items():
            with self.subTest(preset=name):
                self.assertIsInstance(preset["description"], str)
                self.assertIsInstance(preset["settings"], dict)
                self.assertIsInstance(preset["notes"], list)


class TestResolveOverride(unittest.TestCase):
    def test_override_scalare_vince(self):
        resolution = resolve_preset("crypto-company", {"depth": 5})
        self.assertEqual(resolution["settings"]["depth"], 5)
        self.assertEqual(resolution["overridden"], ["depth"])
        self.assertNotIn("depth", resolution["applied"])
        # Le altre impostazioni restano quelle del preset.
        self.assertEqual(resolution["settings"]["max_targets"], 25)
        self.assertEqual(resolution["applied"]["max_targets"], 25)

    def test_override_html_network_path_vince(self):
        resolution = resolve_preset(
            "scam-domain", {"html_network": "/tmp/rete.html"}
        )
        self.assertEqual(
            resolution["settings"]["html_network"], "/tmp/rete.html"
        )
        self.assertEqual(resolution["overridden"], ["html_network"])
        self.assertNotIn("html_network", resolution["applied"])

    def test_override_export_format_vince(self):
        resolution = resolve_preset(
            "crypto-company", {"export_format": ["csv", "jsonl"]}
        )
        self.assertEqual(
            resolution["settings"]["export_format"], ["csv", "jsonl"]
        )
        self.assertEqual(resolution["overridden"], ["export_format"])
        self.assertNotIn("export_format", resolution["applied"])

    def test_override_external_tools_vince(self):
        resolution = resolve_preset("person", {"external_tools": ["maigret"]})
        self.assertEqual(resolution["settings"]["external_tools"], ["maigret"])
        self.assertEqual(resolution["overridden"], ["external_tools"])

    def test_none_e_lista_vuota_non_vincono(self):
        resolution = resolve_preset(
            "crypto-company",
            {"depth": None, "html_network": None, "export_format": []},
        )
        self.assertEqual(resolution["settings"]["depth"], 2)
        self.assertEqual(resolution["settings"]["html_network"], "auto")
        self.assertEqual(resolution["settings"]["export_format"], ["stix"])
        self.assertEqual(resolution["overridden"], [])

    def test_false_esplicito_vince(self):
        resolution = resolve_preset("wallet", {"pivot": False})
        self.assertIs(resolution["settings"]["pivot"], False)
        self.assertEqual(resolution["overridden"], ["pivot"])

    def test_chiave_esplicita_extra_in_settings_non_in_applied(self):
        resolution = resolve_preset("email", {"workers": 4})
        self.assertEqual(resolution["settings"]["workers"], 4)
        self.assertNotIn("workers", resolution["applied"])
        self.assertNotIn("workers", resolution["overridden"])

    def test_preset_sconosciuto_value_error_con_elenco(self):
        with self.assertRaises(ValueError) as ctx:
            resolve_preset("inesistente")
        message = str(ctx.exception)
        self.assertIn("inesistente", message)
        for name in EXPECTED_NAMES:
            self.assertIn(name, message)


class TestDescribe(unittest.TestCase):
    def test_describe_contiene_nome_descrizione_settings_note(self):
        for name in EXPECTED_NAMES:
            with self.subTest(preset=name):
                lines = describe_preset(name)
                text = "\n".join(lines)
                self.assertIn(name, text)
                self.assertIn(PRESETS[name]["description"], text)
                for key, value in EXPECTED_SETTINGS[name].items():
                    self.assertIn(f"{key} = {value}", text)
                for note in PRESETS[name]["notes"]:
                    self.assertIn(note, text)

    def test_describe_sconosciuto(self):
        with self.assertRaises(ValueError):
            describe_preset("inesistente")


class TestApplyToArgs(unittest.TestCase):
    def test_apply_rispetta_explicit_keys(self):
        args = SimpleNamespace(
            preset="crypto-company",
            depth=5,
            html_network="/tmp/rete.html",
            export_format=["csv"],
        )
        resolution = apply_preset_to_args(
            args, {"depth", "html_network", "export_format"}
        )
        # Valori espliciti intatti.
        self.assertEqual(args.depth, 5)
        self.assertEqual(args.html_network, "/tmp/rete.html")
        self.assertEqual(args.export_format, ["csv"])
        # Valori del preset applicati.
        self.assertIs(args.pivot, True)
        self.assertEqual(args.max_targets, 25)
        self.assertIs(args.evidence_bundle, True)
        self.assertIs(args.ai_explain, True)
        self.assertIs(args.ai_entities, True)
        self.assertEqual(args.external_preset, "passive")
        # Risoluzione coerente.
        self.assertEqual(resolution["name"], "crypto-company")
        self.assertEqual(resolution["settings"]["depth"], 5)
        self.assertEqual(
            sorted(resolution["overridden"]),
            ["depth", "export_format", "html_network"],
        )

    def test_apply_imposta_export_format_preset_se_non_esplicito(self):
        args = SimpleNamespace(preset="crypto-company", export_format=[])
        apply_preset_to_args(args, set())
        self.assertEqual(args.export_format, ["stix"])

    def test_apply_person_external_tools(self):
        args = SimpleNamespace(preset="person")
        resolution = apply_preset_to_args(args, set())
        self.assertEqual(args.external_tools, ["sherlock", "maigret"])
        self.assertEqual(args.depth, 1)
        self.assertEqual(resolution["applied"]["external_tools"],
                         ["sherlock", "maigret"])

    def test_apply_nome_esplicito_senza_args_preset(self):
        args = SimpleNamespace(depth=3)
        resolution = apply_preset_to_args(args, {"depth"}, name="wallet")
        self.assertEqual(args.depth, 3)
        self.assertIs(args.pivot, True)
        self.assertEqual(resolution["name"], "wallet")

    def test_apply_senza_preset_value_error(self):
        with self.assertRaises(ValueError):
            apply_preset_to_args(SimpleNamespace(), set())

    def test_apply_preset_sconosciuto(self):
        with self.assertRaises(ValueError):
            apply_preset_to_args(SimpleNamespace(preset="nope"), set())


class TestPresetsNonMutati(unittest.TestCase):
    def test_resolve_e_apply_non_mutano_presets(self):
        before = copy.deepcopy(PRESETS)

        resolution = resolve_preset("crypto-company", {"depth": 9})
        resolution["settings"]["export_format"].append("csv")
        resolution["applied"]["export_format"].append("misp")
        resolution["notes"].append("nota aggiunta dal test")

        args = SimpleNamespace(preset="person")
        apply_preset_to_args(args, set())
        args.external_tools.append("theharvester")

        args2 = SimpleNamespace(preset="crypto-company")
        apply_preset_to_args(args2, set())
        args2.export_format.append("csv")

        self.assertEqual(PRESETS, before)
        # E una nuova risoluzione resta pulita.
        self.assertEqual(
            resolve_preset("crypto-company")["settings"]["export_format"],
            ["stix"],
        )
        self.assertEqual(
            resolve_preset("person")["settings"]["external_tools"],
            ["sherlock", "maigret"],
        )


if __name__ == "__main__":
    unittest.main()
