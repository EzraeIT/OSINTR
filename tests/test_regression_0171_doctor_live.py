"""Regressione v0.17.1: doctor-live falso blocked su HTTP 200 JSON.

Prova dispositivo Analista: crt.sh e VirusTotal HTTP 200 classificati
bloccata anti-bot. JSON valido con parole cloudflare/captcha nei dati
deve essere ok; challenge solo marker HTML reali.
"""
import json, unittest
from osintr.doctor_live import (STATE_AUTH, STATE_BLOCKED, STATE_OK,
    STATE_RATE_LIMIT, catalog_by_id, classify_response)

class DoctorLive0171(unittest.TestCase):
    def setUp(self): self.by_id=catalog_by_id()
    def classify(self,sid,**kw):
        kw.setdefault("key_configured",True)
        return classify_response(self.by_id[sid],**kw)
    def test_virustotal_json200_cloudflare_captcha_nei_dati_ok(self):
        body=json.dumps({"data":{"attributes":{"categories":{"x":"cloudflare captcha access denied"}}}}).encode()
        r=self.classify("virustotal",status=200,body=body,headers={"Content-Type":"application/json; charset=utf-8"})
        self.assertEqual(r.state,STATE_OK); self.assertEqual(r.content_type,"application/json")
        self.assertIn("JSON valido",r.detail_it)
    def test_crtsh_array_json200_ok(self):
        body=b'[{"issuer_name":"Cloudflare Inc","name_value":"example.com captcha"}]'
        r=self.classify("crtsh",status=200,body=body,key_configured=None,headers={"content-type":"application/json"})
        self.assertEqual(r.state,STATE_OK)
    def test_html_captcha_reale_blocked(self):
        for body in (b"<html>Please complete the captcha</html>",
                     b"<html><title>Just a moment...</title>Checking your browser cf-challenge</html>",
                     b'<html><div class="g-recaptcha"></div>Verify you are human</html>'):
            r=self.classify("virustotal",status=200,body=body,headers={"Content-Type":"text/html"})
            self.assertEqual(r.state,STATE_BLOCKED,body)
            self.assertEqual(r.content_type,"text/html"); self.assertTrue(r.body_snippet)
    def test_parole_deboli_html_non_challenge(self):
        r=self.classify("duckduckgo",status=200,key_configured=None,body=b"<html>cloudflare captcha access denied risultati</html>",headers={"Content-Type":"text/html"})
        self.assertEqual(r.state,STATE_OK)
    def test_429_e_auth(self):
        self.assertEqual(self.classify("virustotal",status=429,body=b'{"error":{"message":"quota exceeded"}}').state,STATE_RATE_LIMIT)
        self.assertEqual(self.classify("virustotal",status=401,body=b'{"error":{"message":"invalid api key"}}').state,STATE_AUTH)
        self.assertEqual(self.classify("etherscan",status=200,body=b'{"status":"0","message":"Invalid API Key"}').state,STATE_AUTH)
    def test_snippet_redatto(self):
        secret="FAKE-KEY-DOCTOR-LIVE-12345"
        r=self.classify("virustotal",status=403,body=f"<html>api_key={secret} user@example.com https://x.invalid/?k={secret}</html>".encode(),headers={"Content-Type":"text/html"})
        self.assertNotIn(secret,r.body_snippet); self.assertNotIn(secret,json.dumps(r.to_dict()))
        self.assertIn("[redatto]",r.body_snippet)
if __name__=="__main__": unittest.main()
