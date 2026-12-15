import threading, time, unittest
from osintr.analysis.verdict import compute_verdict
from osintr.sources.cache import CachedHttpClient, HttpCache
from osintr.sources.http_client import HttpClientAdapter, HttpResponse
from osintr.use_cases.pivot import PivotConfig, PivotEngine, extract_entities, is_infra_domain

def cripto_esempio():
    return {"target":"cripto-esempio.com","type":"domain",
      "findings":[{"code":"WEB_ADMIN_PANEL","severity":"low","confidence":"high"}],
      "http_fingerprint":{"content_red_flags":{"noindex":True,"client_area":True,"crypto_arbitrage":True,"return_promise":False,"crypto_services_mentioned":True}},
      "regulators":{"non_compliant":[],"authorized_casp":[]},
      "similar_domains":{"registered_found":[{"domain":"cripto-esempio.net","resolved_ip":"1.2.3.4"},{"domain":"cripto-esempio.online","resolved_ip":"1.2.3.5"}]},
      "virustotal":{"verdetto":"pulito","totale_motori":90,"motori_malevoli":0,"motori_sospetti":0},
      "otx":{"in_pulse":False,"numero_pulse":0},"abuseipdb":{"abuse_confidence_score":0},
      "urlscan_search":{"verdict":"pulito","total":3,"malicious_count":0},
      "source_status":{k:{"status":"ok"} for k in ("virustotal","urlscan_search","abuseipdb","otx","greynoise","whois","abusech","http_fingerprint")}}

class Regression0141(unittest.TestCase):
    def test_cripto_esempio_sospetto_score_coerente(self):
        v=compute_verdict(cripto_esempio())
        self.assertEqual(v["verdict"],"SOSPETTO"); self.assertGreaterEqual(v["score"],30)
        self.assertFalse(any("finding di sito non sono disponibili" in r for r in v["reasons"]))
    def test_provider_typo_solo_registrable(self):
        r=cripto_esempio(); r["target"]="mail.cripto-esempio.com"; r["findings"]=[]; r["http_fingerprint"]={}; r["regulators"]={}; r["similar_domains"]={}
        self.assertFalse(any(s["code"]=="provider_typo" for s in compute_verdict(r)["signals"]))
    def test_pulito_richiede_decisive(self):
        r=cripto_esempio(); r["target"]="ftp.cripto-esempio.com"; r["findings"]=[]; r["http_fingerprint"]={}; r["regulators"]={}; r["similar_domains"]={}
        r["source_status"]["whois"]={"status":"error"}; r["source_status"]["abusech"]={"status":"error"}
        self.assertEqual(compute_verdict(r)["verdict"],"DA VERIFICARE")
    def test_http_post_params_json_via_cache(self):
        seen={}
        class Inner(HttpClientAdapter):
            def request(self,url,method="GET",headers=None,data=None):
                seen.update(url=url,method=method,headers=headers,data=data)
                return HttpResponse(url,200,{},b'{"ok":true}')
        http=CachedHttpClient(Inner(delay=0),HttpCache(":memory:"))
        resp=http.post("https://example.com/x",headers={"A":"b"},params={"q":"1"},json={"a":2})
        self.assertEqual(resp.status,200); self.assertIn("q=1",seen["url"]); self.assertIn(b'"a": 2',seen["data"])
    def test_pivot_no_hostinger_abuse(self):
        self.assertTrue(is_infra_domain("hostinger.com"))
        data={"whois":{"raw":"abuse-tracker@hostinger.com registrant@example.org"}}
        vals=[e.value for e in extract_entities(data,"cripto-esempio.net","domain")]
        self.assertNotIn("abuse-tracker@hostinger.com",vals); self.assertNotIn("hostinger.com",vals)
    def test_pivot_timeout_thread_daemon(self):
        def slow(v,t):
            time.sleep(2); return {"target":v,"type":t,"verdict":{"verdict":"PULITO","score":0}}
        eng=PivotEngine(scanner=slow,config=PivotConfig(depth=0,max_targets=1,seed_timeout=0.1,target_timeout=0.1,workers=1))
        out=eng.run(["example.com"])
        self.assertEqual(out["nodes"][0]["status"],"error")
        self.assertTrue(all(t.daemon for t in threading.enumerate() if t.name.startswith("osintr-pivot")))
if __name__=="__main__": unittest.main()
