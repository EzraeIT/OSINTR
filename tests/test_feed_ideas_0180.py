"""Idee Feed reimplementate (v0.18.0, logica): test offline, nessuna rete.

Copre le quattro funzioni di ``osintr.analysis.feed_ideas``: revisione
pivot username/email, doppia sonda DNS wildcard con resolver fake,
controllo con identita' fantasma e selezione provider senza chiave.
"""

import importlib.util
import unittest

from osintr.analysis.feed_ideas import (
    FEED_IDEA_ATTRIBUTION,
    apply_ghost_control,
    classify_host_against_wildcard,
    classify_identity_status,
    deterministic_wildcard_labels,
    ghost_identity,
    keyless_provider_catalog,
    probe_dns_wildcard,
    review_identity_pivots,
    select_keyless_providers,
)


class AttributionTests(unittest.TestCase):
    def test_idee_attribuite_senza_codice_copiato(self):
        self.assertEqual(len(FEED_IDEA_ATTRIBUTION), 4)
        ideas = " ".join(item["idea"] for item in FEED_IDEA_ATTRIBUTION)
        for name in ("Sherlock", "SubX", "thousand-eyes", "OSINT Terminal"):
            self.assertIn(name, ideas)
        for item in FEED_IDEA_ATTRIBUTION:
            self.assertIn("originale", item["implementation"])


class ClassifyStatusTests(unittest.TestCase):
    def test_quattro_stati_distinti(self):
        self.assertEqual(classify_identity_status("found"), "found")
        self.assertEqual(classify_identity_status("not_found"), "not_found")
        self.assertEqual(classify_identity_status("unavailable"), "unavailable")
        self.assertEqual(classify_identity_status("rate_limit"), "rate_limit")

    def test_codici_http(self):
        self.assertEqual(classify_identity_status(status_code=429), "rate_limit")
        self.assertEqual(classify_identity_status(status_code=404), "not_found")
        self.assertEqual(classify_identity_status(status_code=403), "unavailable")
        self.assertEqual(classify_identity_status(status_code=503), "unavailable")

    def test_disponibilita_username(self):
        # socialscan: "available" = non registrato; "not available" = preso.
        self.assertEqual(
            classify_identity_status(None, "Reddit available"), "not_found"
        )
        self.assertEqual(
            classify_identity_status(None, "username not available"), "found"
        )

    def test_rate_limit_vince_su_unavailable(self):
        self.assertEqual(
            classify_identity_status(
                None, "service unavailable: too many requests (429)"
            ),
            "rate_limit",
        )


class ReviewIdentityPivotsTests(unittest.TestCase):
    REPORT = {
        "username_footprint": {
            "sherlock": {
                "found_on": [
                    "GitHub: https://github.com/alice_dev",
                    "GitLab: https://gitlab.com/alice",
                ],
                "raw_output": "[+] GitHub: https://github.com/alice_dev\n",
            },
            "socialscan": {
                "taken_on": ["GitHub taken"],
                "available_on": ["Reddit available"],
                "unclear_or_errors": [
                    "X: 429 too many requests",
                    "TikTok: connection timeout",
                ],
            },
        },
        "contact_discovery": {
            "contacts_found": [{
                "url": "https://github.com/alice_dev",
                "email": "alice.work@gmail.com",
                "detail": "bio pubblica @alice_alt",
            }],
        },
    }

    def test_conteggi_e_stati_separati(self):
        review = review_identity_pivots(self.REPORT, seed="alice")
        summary = review["summary"]
        self.assertEqual(summary["found"], 4)
        self.assertEqual(summary["not_found"], 1)
        self.assertEqual(summary["rate_limit"], 1)
        self.assertEqual(summary["unavailable"], 1)
        self.assertEqual(summary["decisive"], 5)
        self.assertEqual(summary["inconclusive"], 2)
        self.assertEqual(review["platforms_by_status"]["rate_limit"], ["x"])
        self.assertTrue(any("rate-limit" in w for w in review["warnings"]))

    def test_candidati_con_provenienza_e_confidenza(self):
        review = review_identity_pivots(self.REPORT, seed="alice")
        candidates = {
            (c["kind"], c["value"]): c for c in review["pivot_candidates"]
        }
        # Il seed stesso e' una conferma, non un pivot.
        self.assertNotIn(("username", "alice"), candidates)
        alice_dev = candidates[("username", "alice_dev")]
        # Visto da sherlock (URL) e contact_discovery, ma e' lo stesso
        # profilo sulla stessa piattaforma: una sola catena di evidenza
        # (v0.18.19), non due corroborazioni indipendenti.
        self.assertEqual(alice_dev["independent_sources"], 1)
        # v0.18.30: nome comune + token generico = tetto anti-omonimia,
        # anche con contatto pubblico sullo stesso profilo.
        self.assertGreater(alice_dev["confidence"], 0.65)
        self.assertLessEqual(alice_dev["confidence"], 0.70)
        self.assertEqual(alice_dev["confidence_label"], "media")
        self.assertEqual(alice_dev["match_status"], "possibile_omonimia")
        sources = {p["source"] for p in alice_dev["provenance"]}
        self.assertEqual(sources, {"sherlock", "contact_discovery"})
        email = candidates[("email", "alice.work@gmail.com")]
        self.assertGreater(email["confidence"], 0.8)
        self.assertIn(("username", "alice_alt"), candidates)

    def test_raw_output_non_contato_due_volte(self):
        review = review_identity_pivots(self.REPORT, seed="alice")
        github_found = [
            o for o in review["observations"]
            if o["source"] == "sherlock" and o["platform"] == "github"
        ]
        self.assertEqual(len(github_found), 1)
        self.assertEqual(github_found[0]["url"], "https://github.com/alice_dev")

    def test_holehe_e_email_mascherate_escluse(self):
        review = review_identity_pivots(
            {
                "holehe": {
                    "found_on": ["github.com", "spotify.com"],
                    "broken_or_offline_modules": ["adobe.com (timeout)"],
                },
                "contact_discovery": {
                    "contacts_found": [{
                        "url": "https://github.com/alice",
                        "detail": "contatto a***e@gmail.com e info@azienda.it",
                    }],
                },
            },
            seed="alice@gmail.com",
        )
        self.assertEqual(review["summary"]["found"], 3)
        self.assertEqual(review["summary"]["unavailable"], 1)
        values = {c["value"] for c in review["pivot_candidates"]}
        self.assertNotIn("a***e@gmail.com", values)
        self.assertNotIn("info@azienda.it", values)  # mailbox di ruolo

    def test_lista_record_e_fallback_platforms(self):
        review = review_identity_pivots(
            [
                {"source": "maigret", "platform": "GitHub", "status": "found",
                 "url": "https://github.com/bob_ops", "handle": "bob_ops"},
                {"source": "maigret", "platform": "Reddit",
                 "status": "not_found"},
                {"source": "sherlock", "platform": "X",
                 "detail": "429 rate limit"},
            ],
            seed="bob",
        )
        self.assertEqual(review["summary"]["found"], 1)
        self.assertEqual(review["summary"]["not_found"], 1)
        self.assertEqual(review["summary"]["rate_limit"], 1)
        self.assertEqual(
            review["pivot_candidates"][0]["value"], "bob_ops"
        )
        fallback = review_identity_pivots(
            {"platforms": {
                "GitHub": {"likely_exists": True,
                           "url": "https://github.com/carol_dev"},
                "Reddit": {"likely_exists": False,
                           "url": "https://reddit.com/user/carol"},
            }},
            seed="carol",
        )
        self.assertEqual(fallback["summary"]["found"], 1)
        self.assertEqual(fallback["summary"]["not_found"], 1)

    def test_nessun_esito_decisivo(self):
        review = review_identity_pivots(
            {"source_status": {
                "sherlock": {"status": "skipped", "error": "non installato"},
            }},
            seed="alice",
        )
        self.assertEqual(review["summary"]["decisive"], 0)
        self.assertEqual(review["summary"]["unavailable"], 1)
        self.assertTrue(any("decisivo" in w for w in review["warnings"]))

    def test_vuoto_e_limite(self):
        self.assertEqual(review_identity_pivots(None)["summary"]["total"], 0)
        many = [
            {"source": "sherlock", "platform": f"site{i}", "status": "found",
             "handle": f"alice_{i}"}
            for i in range(10)
        ]
        review = review_identity_pivots(many, seed="alice", limit=3)
        self.assertEqual(len(review["pivot_candidates"]), 3)


class WildcardProbeTests(unittest.TestCase):
    def test_label_deterministiche_e_distinte(self):
        first = deterministic_wildcard_labels("Example.COM.", seed="s1")
        again = deterministic_wildcard_labels("example.com", seed="s1")
        other = deterministic_wildcard_labels("example.com", seed="s2")
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)
        self.assertNotEqual(first[0], first[1])
        for label in first:
            self.assertRegex(label, r"^[a-z0-9-]{1,63}$")

    def test_wildcard_confermato_due_sonde(self):
        calls = []

        def resolver(host, record_type, timeout):
            calls.append((host, record_type))
            return ["192.0.2.10"] if record_type == "A" else []

        result = probe_dns_wildcard("example.com", resolver, seed="test")
        self.assertEqual(result["verdict"], "wildcard_confirmed")
        self.assertTrue(result["is_wildcard"])
        self.assertEqual(result["common_answers"], ["192.0.2.10"])
        # Esattamente due host, tre tipi: nessuna enumerazione.
        self.assertEqual(len({host for host, _ in calls}), 2)
        self.assertEqual(result["queries"], 6)
        self.assertIn("brute force", result["method"])

    def test_risposte_rotanti_wildcard_probabile(self):
        answers = iter([["192.0.2.1"], ["192.0.2.2"]])

        def resolver(host, record_type, timeout):
            return next(answers) if record_type == "A" else []

        result = probe_dns_wildcard(
            "example.com", resolver, record_types=("A",)
        )
        self.assertEqual(result["verdict"], "wildcard_likely")
        self.assertTrue(result["is_wildcard"])
        self.assertEqual(result["common_answers"], [])

    def test_nessun_wildcard_e_sonda_singola(self):
        empty = probe_dns_wildcard(
            "example.com", lambda h, t, to: [], record_types=("A",)
        )
        self.assertEqual(empty["verdict"], "no_wildcard_observed")
        self.assertFalse(empty["is_wildcard"])
        seen = []

        def one_side(host, record_type, timeout):
            seen.append(host)
            return ["192.0.2.1"] if len(seen) == 1 else []

        single = probe_dns_wildcard(
            "example.com", one_side, record_types=("A",)
        )
        self.assertEqual(single["verdict"], "inconclusive")
        self.assertIsNone(single["is_wildcard"])

    def test_resolver_in_errore_e_unavailable_non_assenza(self):
        def broken(host, record_type, timeout):
            raise TimeoutError("dns timeout")

        result = probe_dns_wildcard(
            "example.com", broken, record_types=("A", "AAAA")
        )
        self.assertEqual(result["verdict"], "unavailable")
        self.assertIsNone(result["is_wildcard"])
        self.assertEqual(result["errors"], 4)

    def test_cgnat_scartato_come_artefatto_proxy(self):
        result = probe_dns_wildcard(
            "example.com",
            lambda h, t, to: ["198.18.0.5"] if t == "A" else [],
            record_types=("A",),
        )
        self.assertEqual(result["verdict"], "no_wildcard_observed")
        self.assertEqual(
            result["probes"][0]["discarded_answers"], {"A": ["198.18.0.5"]}
        )

    def test_resolver_forme_brevi_e_validazione(self):
        result = probe_dns_wildcard(
            "https://*.example.com/path",
            lambda host: ["192.0.2.1"],
            record_types=("A",),
        )
        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(result["verdict"], "wildcard_confirmed")
        with self.assertRaises(ValueError):
            probe_dns_wildcard("non un dominio", lambda h, t, to: [])
        with self.assertRaises(ValueError):
            probe_dns_wildcard(
                "example.com", lambda h, t, to: [], record_types=("TXT",)
            )
        with self.assertRaises(TypeError):
            probe_dns_wildcard("example.com", None)

    def test_classifica_host_contro_wildcard(self):
        wildcard = probe_dns_wildcard(
            "example.com",
            lambda h, t, to: ["192.0.2.1"] if t == "A" else [],
            record_types=("A",),
        )
        only = classify_host_against_wildcard({"A": ["192.0.2.1"]}, wildcard)
        self.assertEqual(only["verdict"], "wildcard_only_likely")
        mixed = classify_host_against_wildcard(
            ["192.0.2.1", "192.0.2.99"], wildcard
        )
        self.assertEqual(mixed["verdict"], "mixed")
        self.assertEqual(mixed["own_answers"], ["192.0.2.99"])
        distinct = classify_host_against_wildcard(["192.0.2.99"], wildcard)
        self.assertEqual(distinct["verdict"], "distinct_from_wildcard")
        self.assertEqual(
            classify_host_against_wildcard([], wildcard)["verdict"],
            "no_answers",
        )


class GhostControlTests(unittest.TestCase):
    REAL = [
        {"source": "sherlock", "platform": "GitHub", "status": "found",
         "url": "https://github.com/alice_dev", "handle": "alice_dev"},
        {"source": "sherlock", "platform": "GitLab", "status": "found",
         "url": "https://gitlab.com/alice_dev", "handle": "alice_dev"},
        {"source": "sherlock", "platform": "FakeSite", "status": "found",
         "url": "https://fakesite.example/alice_dev", "handle": "alice_dev"},
    ]

    def test_identita_fantasma_deterministica(self):
        first = ghost_identity("caso-1")
        self.assertEqual(first, ghost_identity("caso-1"))
        self.assertNotEqual(first["value"], ghost_identity("caso-2")["value"])
        self.assertRegex(first["value"], r"^ghost_[0-9a-f]{24}$")
        email = ghost_identity("caso-1", kind="email")
        self.assertTrue(email["value"].endswith("@example.invalid"))
        with self.assertRaises(ValueError):
            ghost_identity("")
        with self.assertRaises(ValueError):
            ghost_identity("x", kind="phone")

    def test_fantasma_found_sottrae_piattaforma(self):
        ghost = [
            {"source": "sherlock", "platform": "github.com",
             "status": "not_found"},
            {"source": "sherlock", "platform": "GitLab",
             "status": "not_found"},
            # La piattaforma dichiara esistente persino il fantasma.
            {"source": "sherlock", "platform": "FakeSite", "status": "found"},
        ]
        result = apply_ghost_control(
            self.REAL, ghost, seed="caso-1", real_seed="alice"
        )
        self.assertEqual(result["control_status"], "contaminated")
        self.assertEqual(result["ghost"]["value"], ghost_identity("caso-1")["value"])
        self.assertEqual(result["summary"]["subtracted_observations"], 1)
        self.assertEqual(
            result["summary"]["estimated_platform_false_positive_rate"],
            round(1 / 3, 3),
        )
        # alice_dev resta, sostenuto dalle piattaforme pulite, ma la
        # provenienza compromessa e' stata rimossa.
        candidate = result["adjusted_candidates"][0]
        self.assertEqual(candidate["value"], "alice_dev")
        platforms = {p["platform"] for p in candidate["provenance"]}
        self.assertEqual(platforms, {"github", "gitlab"})

    def test_candidato_solo_su_piattaforma_compromessa_rimosso(self):
        real = [{
            "source": "sherlock", "platform": "FakeSite", "status": "found",
            "handle": "alice_secret",
        }]
        ghost = [{
            "source": "sherlock", "platform": "FakeSite", "status": "found",
        }]
        result = apply_ghost_control(real, ghost, real_seed="alice")
        self.assertEqual(result["adjusted_candidates"], [])
        self.assertEqual(len(result["subtracted_candidates"]), 1)
        self.assertIn(
            "falso positivo",
            result["subtracted_candidates"][0]["subtracted_reason"],
        )

    def test_fantasma_pulito_e_inconcludente(self):
        clean = apply_ghost_control(
            self.REAL,
            [{"source": "sherlock", "platform": p, "status": "not_found"}
             for p in ("GitHub", "GitLab", "FakeSite")],
            real_seed="alice",
        )
        self.assertEqual(clean["control_status"], "clean")
        self.assertEqual(clean["summary"]["subtracted_observations"], 0)
        inconclusive = apply_ghost_control(
            self.REAL,
            [{"source": "sherlock", "platform": "GitHub",
              "detail": "429 too many requests"}],
            real_seed="alice",
        )
        self.assertEqual(inconclusive["control_status"], "inconclusive")
        self.assertEqual(
            inconclusive["platform_controls"][0]["effect"],
            "downgrade_confidence",
        )
        # Confidenza ridotta rispetto al controllo pulito, nessuna rimozione.
        self.assertLess(
            inconclusive["adjusted_candidates"][0]["confidence"],
            clean["adjusted_candidates"][0]["confidence"],
        )

    def test_controllo_non_eseguito(self):
        result = apply_ghost_control(self.REAL, None, real_seed="alice")
        self.assertEqual(result["control_status"], "not_run")
        self.assertEqual(len(result["adjusted_candidates"]), 1)
        self.assertIsNone(
            result["summary"]["estimated_platform_false_positive_rate"]
        )


class KeylessProviderTests(unittest.TestCase):
    def test_catalogo_solo_provider_esistenti_senza_chiave(self):
        catalog = keyless_provider_catalog()
        self.assertGreaterEqual(len(catalog), 30)
        ids = [item["provider_id"] for item in catalog]
        self.assertEqual(len(ids), len(set(ids)))
        for item in catalog:
            self.assertFalse(item["requires_key"], item["provider_id"])
            self.assertTrue(item["autonomous_without_key"])
            self.assertTrue(item["limit_it"], item["provider_id"])
            self.assertTrue(item["target_types"], item["provider_id"])
            # Il provider deve gia' vivere in un modulo osintr reale.
            self.assertIsNotNone(
                importlib.util.find_spec(item["existing_in"]),
                item["provider_id"],
            )

    def test_catalogo_coerente_con_doctor_live(self):
        from osintr.doctor_live import ACCESS_FREE, ACCESS_OPTIONAL_KEY, get_catalog

        doctor = {spec.source_id: spec.access for spec in get_catalog()}
        for item in keyless_provider_catalog():
            if item["provider_id"] in doctor:
                self.assertIn(
                    doctor[item["provider_id"]],
                    (ACCESS_FREE, ACCESS_OPTIONAL_KEY),
                    item["provider_id"],
                )

    def test_selezione_per_target_e_preset(self):
        domain = select_keyless_providers("domain", preset="scam-domain")
        self.assertEqual(domain["selected_ids"][0], "crtsh")
        self.assertIn("urlscan", domain["selected_ids"])
        self.assertEqual(domain["limits"]["requires_key_count"], 0)
        person = select_keyless_providers(preset="person")
        self.assertEqual(person["target_type"], "username")
        self.assertEqual(person["selected_ids"][:2], ["sherlock", "maigret"])
        email = select_keyless_providers("email", preset="email")
        self.assertIn("holehe", email["selected_ids"])
        self.assertIn("leakcheck", email["selected_ids"])
        self.assertNotIn("crtsh", email["selected_ids"])

    def test_deduzione_target_e_limiti(self):
        inferred = select_keyless_providers(target="alice@gmail.com")
        self.assertEqual(inferred["target_type"], "email")
        capped = select_keyless_providers("company", max_providers=3)
        self.assertEqual(len(capped["selected"]), 3)
        self.assertTrue(capped["over_limit_ids"])
        self.assertEqual(capped["limits"]["max_providers"], 3)
        zero = select_keyless_providers("domain", max_providers=0)
        self.assertEqual(zero["selected"], [])
        self.assertTrue(zero["warnings"])

    def test_esclusioni_chiave_facoltativa_e_tool_locali(self):
        strict = select_keyless_providers(
            "domain", include_optional_key=False
        )
        self.assertNotIn("urlscan", strict["selected_ids"])
        self.assertEqual(strict["limits"]["optional_key_count"], 0)
        no_local = select_keyless_providers(
            "username", include_local_tools=False
        )
        self.assertNotIn("sherlock", no_local["selected_ids"])
        self.assertEqual(no_local["limits"]["local_tool_count"], 0)
        with_local = select_keyless_providers("username")
        self.assertGreater(with_local["limits"]["local_tool_count"], 0)
        self.assertTrue(any("locali" in w for w in with_local["warnings"]))

    def test_only_exclude_e_errori_espliciti(self):
        manual = select_keyless_providers(
            only=["maigret", "sherlock"], exclude=["sherlock"]
        )
        self.assertEqual(manual["selected_ids"], ["maigret"])
        with self.assertRaises(ValueError):
            select_keyless_providers(only=["provider_inventato"])
        with self.assertRaises(ValueError):
            select_keyless_providers("domain", preset="preset-inventato")
        with self.assertRaises(ValueError):
            select_keyless_providers()

    def test_wallet_solo_bitcoin_senza_chiave(self):
        wallet = select_keyless_providers("wallet")
        self.assertEqual(wallet["selected_ids"], ["mempool"])
        self.assertTrue(any("Bitcoin" in w for w in wallet["warnings"]))


if __name__ == "__main__":
    unittest.main()
