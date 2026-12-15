import time, unittest
from osintr.analysis.verdict import compute_verdict
from osintr.domain.targets import Target, TargetType
from osintr.scanners._common import ScannerConfig, ScannerServices
from osintr.scanners.domain import DomainScanner
from osintr.sources.cache import HttpCache, CachedHttpClient, cache_key
from osintr.sources.http_client import HttpResponse
from tests.test_regression_0143 import Http
from osintr.sources.infrastructure import InfrastructureConfig, InfrastructureSources
from osintr.testing.fakes import hermetic_infrastructure_kwargs
import tempfile, os

class R0150(unittest.TestCase):
    def test_typosquat_non_azzerato_da_fiducia(self):
        report={"target":"cripto-esempio.com","type":"domain","similar_domains":{"registered_found":[{"domain":"cripto-esempio.net","resolved_ip":"93.184.216.34"}]},"virustotal":{"verdetto":"pulito","motori_malevoli":0,"motori_sospetti":0,"totale_motori":92},"otx":{"in_pulse":False,"numero_pulse":0},"abusech":{"malicious":False},"whois":{"raw":"Domain Name: X"},"archived_homepage":{"available":True,"source_label":"Wayback","snapshot_date":"2026-08-28","age_label":"107 giorni fa","content_red_flags":{}},"source_status":{"http_fingerprint":{"status":"error"}},"errors":[]}
        v=compute_verdict(report); self.assertGreaterEqual(v["score"],1); self.assertNotEqual(v["verdict"],"PULITO")
    def test_fast_salta_solo_arricchimento_e_profilo(self):
        http=Http(); services=ScannerServices(infrastructure=InfrastructureSources(http=http,config=InfrastructureConfig(),**hermetic_infrastructure_kwargs()),http=http)
        out=DomainScanner(services,ScannerConfig(fast=True,source_timeout=5,workers=4)).scan(Target(raw='esempio.com',normalized='esempio.com',target_type=TargetType.DOMAIN))
        self.assertEqual(out["performance"]["mode"],"fast")
        self.assertIn("http_fingerprint",out["performance"]["source_seconds"])
        self.assertEqual(out["source_status"]["theharvester"]["status"],"skipped")
        self.assertIn("elapsed_seconds",out["source_status"]["dns"])
    def test_fonte_lenta_timeout_non_blocca(self):
        http=Http(); infra=InfrastructureSources(http=http,config=InfrastructureConfig(),**hermetic_infrastructure_kwargs())
        orig=infra.wayback
        def slow(domain):
            time.sleep(1.0); return orig(domain)
        infra.wayback=slow
        services=ScannerServices(infrastructure=infra,http=http)
        t=time.monotonic(); out=DomainScanner(services,ScannerConfig(fast=True,source_timeout=0.2,workers=6)).scan(Target(raw='esempio.com',normalized='esempio.com',target_type=TargetType.DOMAIN))
        self.assertLess(time.monotonic()-t,3)
        self.assertEqual(out["source_status"]["wayback"]["status"],"error")
        self.assertIn("timeout fonte",out["source_status"]["wayback"]["error"])
    def test_cache_persistente_tra_istanze(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"cache.db"); c=HttpCache(path)
            resp=HttpResponse(url="https://crt.sh/?q=esempio.com",status=200,headers={},body=b"[]")
            self.assertTrue(c.put("GET","https://crt.sh/?q=esempio.com",resp))
            c2=HttpCache(path); got=c2.get("GET","https://crt.sh/?q=esempio.com")
            self.assertIsNotNone(got); self.assertEqual(got.body,b"[]")
            self.assertEqual(cache_key("GET","https://crt.sh/?q=esempio.com"),cache_key("GET","https://crt.sh/?q=esempio.com"))
if __name__=="__main__": unittest.main()
