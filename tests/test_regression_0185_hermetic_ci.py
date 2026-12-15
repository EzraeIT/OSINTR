"""Regressione v0.18.5: test scanner dominio ermetici, niente rete reale.

Causa del failure CI (unico, 3.10 e 3.12): il test di cablaggio creava
InfrastructureSources con HTTP fittizio ma resolver DNS/TLS/processi di
default reali. In locale (proxy/CGNAT) example.com non risolveva su IP
globale e GreyNoise senza chiave risultava skipped/error; in CI il DNS
risolve davvero, GreyNoise (keyless) riceveva il 404 del FakeHttp
(IP non osservato = esito valido) e risultava "ok", rompendo
l'asserzione. Fix: doppi ermetici in osintr.testing.fakes
(hermetic_infrastructure_kwargs) in tutti i test che scansionano un
dominio con HTTP fittizio; audit statico qui sotto a guardia futura.
Nessun cambio di comportamento delle scansioni reali.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources.infrastructure import (
    InfrastructureConfig,
    InfrastructureSources,
)
from osintr.testing.fakes import FakeHttp, hermetic_infrastructure_kwargs

ROOT = Path(__file__).resolve().parents[1]


def _infra(http, **kwargs):
    return InfrastructureSources(
        http, config=InfrastructureConfig(**kwargs),
        **hermetic_infrastructure_kwargs(),
    )


class TestGreyNoiseSenzaChiaveErmetico(unittest.TestCase):
    def test_scanner_dominio_greynoise_skipped_anche_con_dns_ci(self):
        # Simula la CI: DNS di sistema che risolve su IP globale e
        # socket TLS che esploderebbe se qualcuno lo aprisse davvero.
        http = FakeHttp()
        services = ScannerServices(infrastructure=_infra(http))
        target = Target(
            raw="example.com", normalized="example.com",
            target_type=TargetType.DOMAIN,
        )
        with mock.patch(
            "osintr.sources.infrastructure.socket.gethostbyname",
            return_value="93.184.216.34",
        ) as gethostbyname, mock.patch(
            "osintr.sources.infrastructure.socket.create_connection",
            side_effect=AssertionError("socket reale in test ermetico"),
        ):
            result = DomainScanner(services).scan(target)
        statuses = result["source_status"]
        # GreyNoise senza chiave e senza IP: skipped deterministico,
        # nessuna chiamata HTTP a GreyNoise, DNS di sistema mai usato.
        self.assertEqual(statuses["greynoise"]["status"], "skipped")
        self.assertFalse(
            any("api.greynoise.io" in call for call in http.calls),
            http.calls,
        )
        gethostbyname.assert_not_called()
        self.assertEqual(result["dns"]["A"], [])

    def test_greynoise_keyless_ok_con_http_mockato(self):
        # Senza chiave ma con IP e risposta mockata: ok (404 = IP non
        # osservato, esito valido del servizio keyless).
        http = FakeHttp()
        http.add(
            "https://api.greynoise.io/v3/community/93.184.216.34",
            {"message": "IP not observed"},
            status=404,
        )
        result = _infra(http).greynoise("93.184.216.34")
        self.assertEqual(result.status.status, "ok")
        self.assertFalse(result.data["seen"])
        self.assertIn("senza chiave", result.data["_note"])


class TestAuditScannerDominioErmetici(unittest.TestCase):
    def test_ogni_scan_dominio_nei_test_e_ermetico(self):
        # Audit: ogni file di test che esegue DomainScanner(...).scan
        # deve usare i doppi ermetici (direttamente o via helper _infra
        # che li inietta), mai resolver/TLS/processi reali di default.
        offenders = []
        for path in sorted((ROOT / "tests").glob("test_*.py")):
            if path.name == Path(__file__).name:
                continue
            text = path.read_text(encoding="utf-8")
            if "DomainScanner" not in text or ".scan(" not in text:
                continue
            if "hermetic_infrastructure_kwargs" in text:
                continue
            offenders.append(path.name)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
