"""Test per le sistemazioni del coordinatore (giro di dicembre 2026).

- Risoluzione DNS consapevole del CGNAT (DoH come riserva quando il DNS
  di sistema restituisce solo indirizzi non globali).
- Fallback RDAP del WHOIS quando il binario `whois` non risponde.
- Sanificazione di NO_PROXY per i sottoprocessi (holehe/socialscan).

Tutti i test usano mock: nessuna rete.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from osintr.ports.processes import ProcessResult
from osintr.scanners._common import process_source
from osintr.sources import infrastructure as infra
from osintr.sources.infrastructure import InfrastructureSources
from osintr.sources.process_runner import sanitized_subprocess_env


class FakeResponse:
    """Doppio minimo di HttpResponse (status/testo/json)."""

    def __init__(self, payload, status=200):
        self.status = status
        self.url = "https://rdap.org/domain/banca-esempio.com.br"
        self.headers = {}
        self.body = json.dumps(payload).encode()
        self.set_cookies = []
        self.error = ""
        self._payload = payload

    @property
    def ok(self):
        return 200 <= self.status < 300

    @property
    def text(self):
        return json.dumps(self._payload)

    def json(self):
        return self._payload


class FakeHttp:
    def __init__(self, payload=None, status=200):
        self.payload = payload
        self.status = status
        self.calls = []

    def get(self, url, headers=None):
        self.calls.append(url)
        return FakeResponse(self.payload, status=self.status)


class FakeRunner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, command, *, timeout, label="", cwd=None, env=None):
        self.calls.append({"command": command, "env": env})
        return self.result


RDAP_PAYLOAD = {
    "events": [
        {"eventAction": "registration", "eventDate": "2024-09-08T10:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2025-09-08T10:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": [None, [["fn", {}, "text", "GoDaddy"]]],
        },
        {
            "roles": ["registrant"],
            "vcardArray": [None, [["fn", {}, "text", "Mario Esempio"]]],
        },
    ],
    "nameservers": [{"ldhName": "ns51.domaincontrol.com"}],
}


class SanitizedEnvTests(unittest.TestCase):
    def test_rimuove_tutti_i_token_ipv6(self):
        with mock.patch.dict(
            os.environ,
            {
                "NO_PROXY": (
                    "localhost,127.0.0.1,::1,[::1],198.19.0.1,"
                    "fd8b:4f84:7d32:99::1,[fd8b:4f84:7d32:99::1],"
                    "example.com:8080"
                ),
                "no_proxy": "::1,example.com",
            },
            clear=False,
        ):
            env = sanitized_subprocess_env()
        self.assertEqual(
            env["NO_PROXY"],
            "localhost,127.0.0.1,198.19.0.1,example.com:8080",
        )
        self.assertEqual(env["no_proxy"], "example.com")

    def test_senza_no_proxy_non_cambia_niente(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            env = sanitized_subprocess_env()
        self.assertNotIn("NO_PROXY", env)
        self.assertNotIn("no_proxy", env)

    def test_non_tocca_altre_variabili(self):
        with mock.patch.dict(
            os.environ, {"NO_PROXY": "::1", "PATH": "/usr/bin"}, clear=True
        ):
            env = sanitized_subprocess_env()
        self.assertNotIn("NO_PROXY", env)
        self.assertEqual(env["PATH"], "/usr/bin")


class PublicAnswersTests(unittest.TestCase):
    def setUp(self):
        infra._DOH_BROKEN_UNTIL = 0.0

    def test_indirizzi_pubblici_restano_come_sono(self):
        with mock.patch("osintr.sources.doh.resolve_doh") as doh:
            out = infra._public_answers_or_doh(
                "example.com", "A", ("93.184.216.34",)
            )
        doh.assert_not_called()
        self.assertEqual(out, ("93.184.216.34",))

    def test_cgnat_sostituito_con_doh(self):
        result = mock.Mock()
        result.addresses = ["93.184.216.34"]
        with mock.patch(
            "osintr.sources.doh.resolve_doh", return_value=result
        ) as doh:
            out = infra._public_answers_or_doh(
                "banca-esempio.com.br", "A", ("198.18.98.252",)
            )
        doh.assert_called_once()
        self.assertEqual(out, ("93.184.216.34",))

    def test_doh_vuoto_tiene_le_risposte_originali(self):
        result = mock.Mock()
        result.addresses = []
        with mock.patch(
            "osintr.sources.doh.resolve_doh", return_value=result
        ):
            out = infra._public_answers_or_doh(
                "banca-esempio.com.br", "A", ("198.18.98.252",)
            )
        self.assertEqual(out, ("198.18.98.252",))

    def test_record_non_a_non_toccati(self):
        with mock.patch("osintr.sources.doh.resolve_doh") as doh:
            out = infra._public_answers_or_doh(
                "example.com", "MX", ("198.18.98.252",)
            )
        doh.assert_not_called()
        self.assertEqual(out, ("198.18.98.252",))


class HostResolverTests(unittest.TestCase):
    def setUp(self):
        infra._DOH_BROKEN_UNTIL = 0.0

    def test_ip_pubblico_restituito_diretto(self):
        with mock.patch(
            "osintr.sources.infrastructure.socket.gethostbyname",
            return_value="93.184.216.34",
        ):
            self.assertEqual(
                infra._default_host_resolver("example.com"), "93.184.216.34"
            )

    def test_cgnat_risolto_via_doh(self):
        result = mock.Mock()
        result.addresses = ["93.184.216.34"]
        with (
            mock.patch(
                "osintr.sources.infrastructure.socket.gethostbyname",
                return_value="198.18.98.252",
            ),
            mock.patch(
                "osintr.sources.doh.resolve_domain", return_value=result
            ),
        ):
            self.assertEqual(
                infra._default_host_resolver("banca-esempio.com.br"),
                "93.184.216.34",
            )

    def test_cgnat_senza_doh_solglieva_errore_onesto(self):
        result = mock.Mock()
        result.addresses = []
        with (
            mock.patch(
                "osintr.sources.infrastructure.socket.gethostbyname",
                return_value="198.18.98.252",
            ),
            mock.patch(
                "osintr.sources.doh.resolve_domain", return_value=result
            ),
        ):
            with self.assertRaises(OSError) as ctx:
                infra._default_host_resolver("banca-esempio.com.br")
        self.assertIn("non verificabile", str(ctx.exception))


class CircuitBreakerTests(unittest.TestCase):
    def setUp(self):
        infra._DOH_BROKEN_UNTIL = 0.0

    def tearDown(self):
        infra._DOH_BROKEN_UNTIL = 0.0

    def test_fallimento_trasporto_blocca_i_tentativi_successivi(self):
        result = mock.Mock()
        result.addresses = []
        result.error = (
            "Il resolver DNS-over-HTTPS Google non è raggiungibile "
            "(rete o timeout): controlla la connessione e riprova più tardi."
        )
        with mock.patch(
            "osintr.sources.doh.resolve_doh", return_value=result
        ) as doh:
            out1 = infra._public_answers_or_doh(
                "banca-esempio.com.br", "A", ("198.18.98.252",)
            )
            out2 = infra._public_answers_or_doh(
                "banca-esempio.com.br", "A", ("198.18.98.252",)
            )
        self.assertEqual(doh.call_count, 1)
        self.assertEqual(out1, ("198.18.98.252",))
        self.assertEqual(out2, ("198.18.98.252",))

    def test_nxdomain_non_fa_scattare_il_salvavita(self):
        result = mock.Mock()
        result.addresses = []
        result.error = (
            "Risoluzione DNS-over-HTTPS di inesistente.example fallita "
            "(Google): dominio inesistente (NXDOMAIN)."
        )
        with mock.patch(
            "osintr.sources.doh.resolve_doh", return_value=result
        ) as doh:
            infra._public_answers_or_doh(
                "inesistente.example", "A", ("198.18.98.252",)
            )
            infra._public_answers_or_doh(
                "inesistente.example", "A", ("198.18.98.252",)
            )
        self.assertEqual(doh.call_count, 2)


class WhoisRdapFallbackTests(unittest.TestCase):
    def _sources(self, http):
        runner = FakeRunner(
            ProcessResult(
                ("whois", "banca-esempio.com.br"),
                1,
                "",
                "fgets: Connection reset by peer",
            )
        )
        return InfrastructureSources(http=http, process_runner=runner)

    def test_fallback_rdap_restituisce_proprietario_e_data(self):
        sources = self._sources(FakeHttp(RDAP_PAYLOAD))
        result = sources.whois("banca-esempio.com.br")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data.get("fonte"), "rdap")
        self.assertEqual(result.data.get("owner"), "Mario Esempio")
        raw = str(result.data.get("raw") or "")
        self.assertIn("owner: Mario Esempio", raw)
        self.assertIn("created: 2024-09-08", raw)
        self.assertIn("registrar: GoDaddy", raw)

    def test_rdap_fallito_torna_errore_originale(self):
        sources = self._sources(FakeHttp({}, status=404))
        result = sources.whois("banca-esempio.com.br")
        self.assertNotEqual(result.status.status, "ok")
        self.assertIn("Connection reset", str(result.status.error or ""))

    def test_binario_ok_non_chiama_rdap(self):
        http = FakeHttp(RDAP_PAYLOAD)
        runner = FakeRunner(
            ProcessResult(
                ("whois", "banca-esempio.com.br"),
                0,
                "domain: banca-esempio.com.br\nowner: Mario Esempio\n",
                "",
            )
        )
        sources = InfrastructureSources(http=http, process_runner=runner)
        result = sources.whois("banca-esempio.com.br")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(http.calls, [])
        self.assertIn("Mario Esempio", str(result.data.get("raw") or ""))


class ProcessSourceEnvTests(unittest.TestCase):
    def test_process_source_sanitizza_no_proxy(self):
        runner = FakeRunner(ProcessResult(("holehe", "a@b.c"), 0, "ok", ""))
        with mock.patch.dict(
            os.environ, {"NO_PROXY": "localhost,::1"}, clear=False
        ):
            result = process_source(
                runner, "holehe", ["holehe", "a@b.c"], 10.0, label="test"
            )
        self.assertEqual(result.status.status, "ok")
        env = runner.calls[0]["env"]
        self.assertIsNotNone(env)
        self.assertEqual(env.get("NO_PROXY"), "localhost")


class ToolResolutionTests(unittest.TestCase):
    def test_risolve_strumento_accanto_all_interprete(self):
        import stat
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tool = os.path.join(tmp, "holehe")
            with open(tool, "w") as handle:
                handle.write("#!/bin/sh\necho ok\n")
            os.chmod(tool, 0o755)
            runner = FakeRunner(ProcessResult((tool, "a@b.c"), 0, "ok", ""))
            with (
                mock.patch("osintr.scanners._common.shutil.which", return_value=None),
                mock.patch(
                    "osintr.scanners._common.sys.executable",
                    os.path.join(tmp, "python"),
                ),
            ):
                result = process_source(
                    runner, "holehe", ["holehe", "a@b.c"], 10.0, label="test"
                )
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(runner.calls[0]["command"][0], tool)

    def test_sul_path_non_cambia_comando(self):
        runner = FakeRunner(ProcessResult(("holehe", "a@b.c"), 0, "ok", ""))
        with mock.patch(
            "osintr.scanners._common.shutil.which", return_value="/usr/bin/holehe"
        ):
            result = process_source(
                runner, "holehe", ["holehe", "a@b.c"], 10.0, label="test"
            )
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(runner.calls[0]["command"], ["holehe", "a@b.c"])


class WhoisGarbageTests(unittest.TestCase):
    SANDBOX_MSG = (
        "muse: Other TCP connections is turned off for this assistant. "
        "To allow it, ask the user to open Muse settings -> Permissions "
        "-> Direct network protocols and switch other_tcp from Deny to Ask."
    )

    def _sources(self, http, stdout):
        runner = FakeRunner(
            ProcessResult(("whois", "banca-esempio.com.br"), 0, stdout, "")
        )
        return InfrastructureSources(http=http, process_runner=runner)

    def test_output_sandbox_non_e_record_rdap_ok(self):
        sources = self._sources(FakeHttp(RDAP_PAYLOAD), self.SANDBOX_MSG)
        result = sources.whois("banca-esempio.com.br")
        self.assertEqual(result.status.status, "ok")
        self.assertEqual(result.data.get("fonte"), "rdap")
        self.assertEqual(result.data.get("owner"), "Mario Esempio")

    def test_output_sandbox_e_rdap_fallito_errore_onesto(self):
        sources = self._sources(FakeHttp({}, status=404), self.SANDBOX_MSG)
        result = sources.whois("banca-esempio.com.br")
        self.assertNotEqual(result.status.status, "ok")
        self.assertIn("non riconoscibile", str(result.status.error or ""))

    def test_record_vero_non_toccato(self):
        self.assertTrue(
            infra._looks_like_whois_record(
                "% Copyright NIC.br\n\ndomain: banca-esempio.com.br\nowner: Mario Esempio\n"
            )
        )
        self.assertFalse(infra._looks_like_whois_record(self.SANDBOX_MSG))
        self.assertFalse(infra._looks_like_whois_record(""))


class TlsProbeTests(unittest.TestCase):
    def test_ip_cgnat_rifiutato_prima_della_connessione(self):
        with mock.patch(
            "osintr.sources.infrastructure._default_host_resolver",
            return_value="198.18.98.252",
        ):
            with self.assertRaises(OSError) as ctx:
                infra._default_tls_probe("banca-esempio.com.br", 5.0)
        self.assertIn("non consentita", str(ctx.exception))

    def test_ip_reale_procede_alla_connessione(self):
        with (
            mock.patch(
                "osintr.sources.infrastructure._default_host_resolver",
                return_value="93.184.216.34",
            ),
            mock.patch(
                "osintr.sources.infrastructure.socket.create_connection",
                side_effect=OSError("connessione rifiutata"),
            ),
        ):
            with self.assertRaises(OSError) as ctx:
                infra._default_tls_probe("banca-esempio.com.br", 5.0)
        self.assertIn("connessione rifiutata", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
