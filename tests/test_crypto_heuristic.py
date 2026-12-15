"""Test offline per osintr.analysis.crypto_heuristic (fixture mock)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from osintr.analysis.crypto_heuristic import (
    analyze_wallet_heuristics,
    load_local_labels,
    local_labels_path,
)

TARGET = "0x" + "Aa" * 20
TARGET_LOWER = TARGET.lower()
ALICE = "0x" + "11" * 20
BOB = "0x" + "22" * 20
CAROL = "0x" + "33" * 20
DAVE = "0x" + "44" * 20
ERIN = "0x" + "55" * 20
FRANK = "0x" + "66" * 20
BASE = 1_700_000_000  # epoch secondi


def transfer(sender, recipient, value, when, token="USDT", tx_hash=None):
    return {
        "token": token,
        "value": value,
        "from": sender,
        "to": recipient,
        "time": when,
        "hash": tx_hash or f"0xhash{when}{value}",
    }


def snapshot(transfers, chain="bsc"):
    return {"chain": chain, "address": TARGET, "token_transfers": transfers}


def codes(section):
    return [finding["code"] for finding in section["findings"]]


def pattern_codes(section):
    return [pattern["code"] for pattern in section["patterns"]]


class CounterpartiesTest(unittest.TestCase):
    def test_aggregates_in_out_tokens_and_dates(self):
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET_LOWER, 100.5, BASE),
                        # epoch millisecondi, controparte in maiuscolo
                        transfer(ALICE.upper().replace("0X", "0x"), TARGET, 50, (BASE + 3600) * 1000, token="BUSD"),
                        transfer(TARGET, ALICE, 20, BASE + 7200),
                        transfer(TARGET, BOB, 5, BASE + 60),
                        # self-transfer: escluso dalle controparti
                        transfer(TARGET, TARGET_LOWER, 999, BASE + 120),
                        # trasferimento tra terzi: ignorato
                        transfer(BOB, CAROL, 777, BASE + 180),
                        # riga malformata: ignorata senza crash
                        {"token": "USDT", "value": "x"},
                        "non-un-dict",
                    ]
                )
            ],
        )
        self.assertEqual(section["address"], TARGET)
        # 4 flussi + 1 self; terzi e malformati non contati
        self.assertEqual(section["sample_transfers"], 5)
        counterparties = section["counterparties"]
        self.assertEqual([c["address"] for c in counterparties], [ALICE, BOB])
        alice = counterparties[0]
        self.assertEqual(alice["direction"], "both")
        self.assertEqual(alice["tx_count"], 3)
        self.assertEqual(alice["total_in"], 150.5)
        self.assertEqual(alice["total_out"], 20.0)
        self.assertEqual(alice["tokens"], ["BUSD", "USDT"])
        self.assertEqual(alice["first_seen"], "2023-11-14T22:13:20Z")
        self.assertEqual(alice["last_seen"], "2023-11-15T00:13:20Z")
        self.assertEqual(alice["labels"], [])
        self.assertEqual(alice["confidence"], "alta")
        self.assertEqual(counterparties[1]["direction"], "out")
        self.assertTrue(
            any("Campione limitato" in limit for limit in section["limits"])
        )

    def test_max_25_counterparties_sorted_by_volume(self):
        transfers = [
            transfer(f"0x{i:040x}", TARGET, float(i), BASE + i)
            for i in range(1, 31)
        ]
        section = analyze_wallet_heuristics(TARGET, [snapshot(transfers)])
        self.assertEqual(len(section["counterparties"]), 25)
        volumes = [c["total_in"] for c in section["counterparties"]]
        self.assertEqual(volumes, sorted(volumes, reverse=True))
        self.assertEqual(volumes[0], 30.0)
        self.assertTrue(any("prime 25" in limit for limit in section["limits"]))

    def test_malformed_inputs_do_not_crash(self):
        for snapshots in (None, [], "testo", [None, 42, {"token_transfers": "x"}]):
            section = analyze_wallet_heuristics(TARGET, snapshots)
            self.assertEqual(section["sample_transfers"], 0)
            self.assertEqual(section["counterparties"], [])
            self.assertEqual(section["findings"], [])


class ExposureTest(unittest.TestCase):
    def _snapshots(self):
        return [
            snapshot(
                [
                    transfer(ALICE, TARGET, 100, BASE),
                    transfer(TARGET, BOB, 40, BASE + 60),
                    transfer(TARGET, CAROL, 10, BASE + 120),
                ]
            )
        ]

    def test_sanctioned_counterparty_finding_target_not_checked(self):
        checked = []

        def sanctions_match(address):
            checked.append(address)
            return ["OFAC SDN"] if address == ALICE else []

        section = analyze_wallet_heuristics(
            TARGET, self._snapshots(), sanctions_match=sanctions_match
        )
        self.assertNotIn(TARGET, checked)
        self.assertNotIn(TARGET_LOWER, [c.lower() for c in checked])
        self.assertEqual(
            section["exposure"]["sanctioned"],
            [{"address": ALICE, "lists": ["OFAC SDN"]}],
        )
        finding = section["findings"][0]
        self.assertEqual(finding["code"], "CRYPTO_SANCTIONED_COUNTERPARTY")
        self.assertEqual(finding["severity"], "critical")
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["kind"], "heuristic")
        self.assertEqual(finding["area"], "onchain")
        self.assertEqual(finding["params"]["address"], ALICE)
        self.assertEqual(finding["params"]["lists"], ["OFAC SDN"])

    def test_mixer_finding_only_with_documented_label(self):
        labels = {
            BOB: {
                "type": "mixer",
                "label": "Servizio Esempio",
                "source": "lista pubblica di esempio, 2026",
            },
            CAROL: {
                "type": "exchange",
                "label": "Exchange Esempio",
                "source": "dataset locale documentato",
            },
        }
        section = analyze_wallet_heuristics(
            TARGET, self._snapshots(), labels=labels
        )
        self.assertIn("CRYPTO_MIXER_EXPOSURE", codes(section))
        mixer = [
            f for f in section["findings"] if f["code"] == "CRYPTO_MIXER_EXPOSURE"
        ][0]
        self.assertEqual(mixer["severity"], "high")
        self.assertEqual(mixer["confidence"], "medium")
        self.assertEqual(
            section["exposure"]["mixer"],
            [
                {
                    "address": BOB,
                    "label": "Servizio Esempio",
                    "source": "lista pubblica di esempio, 2026",
                }
            ],
        )
        # exchange: esposizione informativa, nessun finding
        self.assertEqual(len(section["exposure"]["exchange"]), 1)
        self.assertEqual(len(section["findings"]), 1)
        bob = [c for c in section["counterparties"] if c["address"] == BOB][0]
        self.assertEqual(bob["labels"][0]["type"], "mixer")

    def test_no_label_no_mixer_finding(self):
        section = analyze_wallet_heuristics(TARGET, self._snapshots())
        self.assertNotIn("CRYPTO_MIXER_EXPOSURE", codes(section))
        self.assertEqual(section["exposure"]["mixer"], [])

    def test_undocumented_label_ignored(self):
        labels = {BOB: {"type": "mixer", "label": "Senza fonte"}}
        section = analyze_wallet_heuristics(
            TARGET, self._snapshots(), labels=labels
        )
        self.assertNotIn("CRYPTO_MIXER_EXPOSURE", codes(section))
        self.assertEqual(section["exposure"]["mixer"], [])

    def test_bridge_label_informative_only(self):
        labels = {
            BOB.upper().replace("0X", "0x"): {
                "type": "bridge",
                "label": "Bridge Esempio",
                "source": "dataset locale documentato",
            }
        }
        section = analyze_wallet_heuristics(
            TARGET, self._snapshots(), labels=labels
        )
        self.assertEqual(len(section["exposure"]["bridge"]), 1)
        self.assertEqual(section["findings"], [])


class PatternsTest(unittest.TestCase):
    def test_rapid_pass_through(self):
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(TARGET, BOB, 90, BASE + 1800),
                    ]
                )
            ],
        )
        self.assertIn("CRYPTO_RAPID_PASSTHROUGH", pattern_codes(section))
        self.assertIn("CRYPTO_RAPID_PASSTHROUGH", codes(section))
        pattern = section["patterns"][0]
        self.assertEqual(pattern["confidence"], "media")
        self.assertIn("80%", pattern["detail"])
        self.assertIn("1 ora", pattern["detail"])
        self.assertEqual(pattern["evidence"]["delta_seconds"], 1800)
        self.assertEqual(pattern["evidence"]["ratio_percent"], 90.0)
        finding = section["findings"][0]
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["confidence"], "medium")

    def test_no_rapid_below_threshold_or_window(self):
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(TARGET, BOB, 70, BASE + 600),
                        transfer(ALICE, TARGET, 100, BASE + 10_000),
                        transfer(TARGET, BOB, 95, BASE + 20_000),
                    ]
                )
            ],
        )
        self.assertNotIn("CRYPTO_RAPID_PASSTHROUGH", pattern_codes(section))

    def test_peel_chain_with_residual(self):
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(TARGET, BOB, 30, BASE + 86_400),
                        transfer(TARGET, CAROL, 20, BASE + 172_800),
                        transfer(TARGET, DAVE, 10, BASE + 259_200),
                    ]
                )
            ],
        )
        self.assertIn("CRYPTO_PEEL_CHAIN", pattern_codes(section))
        pattern = [
            p for p in section["patterns"] if p["code"] == "CRYPTO_PEEL_CHAIN"
        ][0]
        self.assertEqual(pattern["evidence"]["exit_count"], 3)
        self.assertEqual(pattern["evidence"]["distinct_counterparties"], 3)
        self.assertEqual(pattern["evidence"]["residual_amount"], 40.0)
        self.assertIn("almeno 3 uscite", pattern["detail"])
        finding = [
            f for f in section["findings"] if f["code"] == "CRYPTO_PEEL_CHAIN"
        ][0]
        self.assertEqual(finding["severity"], "low")

    def test_peel_requires_residual_and_distinct_counterparties(self):
        no_residual = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(TARGET, BOB, 30, BASE),
                        transfer(TARGET, CAROL, 20, BASE + 60),
                        transfer(TARGET, DAVE, 10, BASE + 120),
                    ]
                )
            ],
        )
        self.assertNotIn("CRYPTO_PEEL_CHAIN", pattern_codes(no_residual))
        repeated = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(TARGET, BOB, 30, BASE + 86_400),
                        transfer(TARGET, BOB, 20, BASE + 172_800),
                        transfer(TARGET, BOB, 10, BASE + 259_200),
                    ]
                )
            ],
        )
        self.assertNotIn("CRYPTO_PEEL_CHAIN", pattern_codes(repeated))

    def test_round_amounts(self):
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(BOB, TARGET, 250, BASE + 86_400),
                        transfer(CAROL, TARGET, 50, BASE + 172_800),
                        transfer(DAVE, TARGET, 37.41, BASE + 259_200),
                    ]
                )
            ],
        )
        self.assertIn("CRYPTO_ROUND_AMOUNTS", pattern_codes(section))
        pattern = [
            p for p in section["patterns"] if p["code"] == "CRYPTO_ROUND_AMOUNTS"
        ][0]
        self.assertEqual(pattern["evidence"]["round_count"], 3)
        self.assertEqual(pattern["evidence"]["total_count"], 4)
        self.assertIn("50%", pattern["detail"])
        finding = [
            f for f in section["findings"] if f["code"] == "CRYPTO_ROUND_AMOUNTS"
        ][0]
        self.assertEqual(finding["severity"], "low")

    def test_round_amounts_needs_four_tx(self):
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(BOB, TARGET, 200, BASE + 60),
                        transfer(CAROL, TARGET, 500, BASE + 120),
                    ]
                )
            ],
        )
        self.assertNotIn("CRYPTO_ROUND_AMOUNTS", pattern_codes(section))

    def test_deposit_pattern_weak_no_finding(self):
        deposits = [
            transfer(addr, TARGET, 10, BASE + index * 3600)
            for index, addr in enumerate([ALICE, BOB, CAROL, DAVE, ERIN])
        ]
        section = analyze_wallet_heuristics(
            TARGET,
            [snapshot(deposits + [transfer(TARGET, FRANK, 48, BASE + 86_400)])],
        )
        self.assertIn("CRYPTO_DEPOSIT_PATTERN", pattern_codes(section))
        pattern = [
            p
            for p in section["patterns"]
            if p["code"] == "CRYPTO_DEPOSIT_PATTERN"
        ][0]
        self.assertEqual(pattern["confidence"], "bassa")
        self.assertIn("debole", pattern["detail"])
        self.assertEqual(pattern["evidence"]["distinct_counterparties"], 5)
        # pattern debole dichiarato: nessun finding dedicato
        self.assertNotIn("CRYPTO_DEPOSIT_PATTERN", codes(section))


class GenericTransactionsTest(unittest.TestCase):
    BTC_TARGET = "bc1qtarget000000000000000000000000000000"
    BTC_OTHER = "bc1qother0000000000000000000000000000000"
    BTC_DEST = "bc1qdest00000000000000000000000000000000"

    def test_co_spend_cluster(self):
        section = analyze_wallet_heuristics(
            self.BTC_TARGET,
            [
                {
                    "chain": "btc",
                    "address": self.BTC_TARGET,
                    "transactions": [
                        {
                            "txid": "tx1",
                            "time": BASE,
                            "inputs": [
                                {"address": self.BTC_TARGET, "value": 0.6},
                                {"address": self.BTC_OTHER, "value": 0.5},
                            ],
                            "outputs": [
                                {"address": self.BTC_DEST, "value": 1.0},
                                {"address": self.BTC_TARGET, "value": 0.09},
                            ],
                        }
                    ],
                }
            ],
        )
        self.assertEqual(section["sample_transfers"], 1)
        self.assertEqual(
            section["cluster"]["co_spend_addresses"], [self.BTC_OTHER]
        )
        self.assertEqual(section["cluster"]["confidence"], "media")
        self.assertIn("CoinJoin", section["cluster"]["note"])
        self.assertTrue(
            any("CoinJoin" in limit for limit in section["limits"])
        )
        # la co-spesa non e' una controparte; lo e' la destinazione
        addresses = [c["address"] for c in section["counterparties"]]
        self.assertEqual(addresses, [self.BTC_DEST])
        dest = section["counterparties"][0]
        self.assertEqual(dest["direction"], "out")
        self.assertEqual(dest["total_out"], 1.0)
        self.assertEqual(dest["tokens"], ["BTC"])

    def test_generic_inflow_allocated_by_inputs(self):
        section = analyze_wallet_heuristics(
            self.BTC_TARGET,
            [
                {
                    "chain": "btc",
                    "address": self.BTC_TARGET,
                    "transactions": [
                        {
                            "txid": "tx2",
                            "time": BASE,
                            "inputs": [
                                {"address": self.BTC_OTHER, "value": 3.0},
                                {"address": self.BTC_DEST, "value": 1.0},
                            ],
                            "outputs": [
                                {"address": self.BTC_TARGET, "value": 2.0},
                                {"address": FRANK, "value": 1.9},
                            ],
                        }
                    ],
                }
            ],
        )
        by_address = {c["address"]: c for c in section["counterparties"]}
        self.assertEqual(by_address[self.BTC_OTHER]["total_in"], 1.5)
        self.assertEqual(by_address[self.BTC_DEST]["total_in"], 0.5)
        self.assertEqual(by_address[self.BTC_OTHER]["confidence"], "media")
        self.assertTrue(
            any("proporzione agli input" in limit for limit in section["limits"])
        )

    def test_btc_recent_txs_without_counterparties_declared(self):
        section = analyze_wallet_heuristics(
            self.BTC_TARGET,
            [
                {
                    "chain": "btc",
                    "address": self.BTC_TARGET,
                    "balance_btc": 0.25,
                    "tx_count": 42,
                    "recent_txs": [
                        {
                            "txid": "abc123",
                            "confirmed": True,
                            "block_time": BASE,
                            "fee_sat": 1200,
                        },
                        {
                            "txid": "def456",
                            "confirmed": False,
                            "block_time": None,
                            "fee_sat": 800,
                        },
                    ],
                }
            ],
        )
        self.assertEqual(section["sample_transfers"], 0)
        self.assertEqual(section["counterparties"], [])
        self.assertEqual(section["cluster"]["co_spend_addresses"], [])
        self.assertEqual(section["cluster"]["confidence"], "bassa")
        self.assertTrue(
            any(
                "recent_txs" in limit and "controparti" in limit
                for limit in section["limits"]
            )
        )


class LocalLabelsTest(unittest.TestCase):
    def _write(self, payload) -> Path:
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        with handle:
            if isinstance(payload, str):
                handle.write(payload)
            else:
                json.dump(payload, handle)
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def test_load_dict_and_list_forms(self):
        entry = {
            "type": "Mixer",
            "label": "Servizio Esempio",
            "source": "lista pubblica di esempio",
        }
        from_dict = load_local_labels(self._write({BOB: entry}))
        self.assertEqual(
            from_dict,
            {
                BOB: {
                    "type": "mixer",
                    "label": "Servizio Esempio",
                    "source": "lista pubblica di esempio",
                }
            },
        )
        from_list = load_local_labels(
            self._write([{"address": BOB, **entry}])
        )
        self.assertEqual(from_list, from_dict)

    def test_missing_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                load_local_labels(Path(tmp) / "assente.json"), {}
            )

    def test_invalid_labels_raise_italian_value_error(self):
        invalid_payloads = [
            "{json rotto",
            json.dumps("testo"),
            {BOB: {"type": "sconosciuto", "label": "X", "source": "Y"}},
            {BOB: {"type": "mixer", "source": "Y"}},
            {BOB: {"type": "mixer", "label": "X"}},
            {BOB: {"type": "mixer", "label": " ", "source": "Y"}},
            [{"type": "mixer", "label": "X", "source": "Y"}],
            [
                {"address": BOB, "type": "mixer", "label": "X", "source": "Y"},
                {
                    "address": BOB.upper().replace("0X", "0x"),
                    "type": "bridge",
                    "label": "Z",
                    "source": "Y",
                },
            ],
        ]
        for payload in invalid_payloads:
            with self.subTest(payload=str(payload)[:60]):
                with self.assertRaises(ValueError) as caught:
                    load_local_labels(self._write(payload))
                self.assertIn("label crypto", str(caught.exception))

    def test_local_labels_path_default_and_env_override(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            path = local_labels_path()
        self.assertEqual(path.name, "crypto_labels.json")
        self.assertEqual(path.parent.name, ".osintr")
        with mock.patch.dict(
            os.environ, {"OSINTR_CRYPTO_LABELS": "~/dataset/labels.json"}
        ):
            overridden = local_labels_path()
        self.assertTrue(str(overridden).endswith("dataset/labels.json"))
        self.assertNotIn("~", str(overridden))


class WordingTest(unittest.TestCase):
    def test_no_identity_attribution_wording(self):
        labels = {
            BOB: {
                "type": "mixer",
                "label": "Servizio Esempio",
                "source": "lista pubblica di esempio",
            }
        }
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(TARGET, BOB, 90, BASE + 600),
                    ]
                )
            ],
            sanctions_match=lambda addr: ["OFAC SDN"] if addr == ALICE else [],
            labels=labels,
        )
        text = json.dumps(section, ensure_ascii=False).lower()
        for forbidden in (
            "titolare",
            "persona",
            "proprietario",
            "identità",
            "identita",
            "owner",
            "identity",
        ):
            self.assertNotIn(forbidden, text)
        self.assertIn("controparte", text)

    def test_finding_codes_limited_to_allowed_set(self):
        labels = {
            BOB: {
                "type": "mixer",
                "label": "Servizio Esempio",
                "source": "lista pubblica di esempio",
            },
            CAROL: {
                "type": "bridge",
                "label": "Bridge Esempio",
                "source": "lista pubblica di esempio",
            },
        }
        section = analyze_wallet_heuristics(
            TARGET,
            [
                snapshot(
                    [
                        transfer(ALICE, TARGET, 100, BASE),
                        transfer(TARGET, BOB, 90, BASE + 600),
                        transfer(TARGET, CAROL, 50, BASE + 86_400),
                    ]
                )
            ],
            sanctions_match=lambda addr: ["OFAC SDN"] if addr == ALICE else [],
            labels=labels,
        )
        allowed = {
            "CRYPTO_SANCTIONED_COUNTERPARTY",
            "CRYPTO_MIXER_EXPOSURE",
            "CRYPTO_RAPID_PASSTHROUGH",
            "CRYPTO_PEEL_CHAIN",
            "CRYPTO_ROUND_AMOUNTS",
        }
        self.assertTrue(set(codes(section)) <= allowed)


if __name__ == "__main__":
    unittest.main()
