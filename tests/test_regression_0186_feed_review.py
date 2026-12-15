import unittest
from osintr.analysis.correlation import find_correlations, correlation_index
from osintr.analysis.outcomes import classify_source_outcome
from osintr.analysis.verdict import compute_verdict
class T(unittest.TestCase):
 def test_provisional(self):
  r={"a.com":{"type":"domain","phone":"+390612345678"},"b.com":{"type":"domain","phone":"+390612345678"}}
  c=find_correlations(r)[0]
  self.assertEqual(c["review_status"],"provisional"); self.assertFalse(c["identity_assertion"])
  self.assertEqual(len(c["review"]["citations"]),2); self.assertTrue(c["review"]["confirm_with"])
  self.assertFalse(correlation_index(r).correlations[0].metadata["identity_assertion"])
 def test_blocked_not_risk(self):
  o=classify_source_outcome("error","403 captcha")
  self.assertEqual(o["outcome"],"error_blocked"); self.assertFalse(o["counts_as_risk"]); self.assertFalse(o["counts_as_absence"])
  v=compute_verdict({"target":"x.com","type":"domain","source_status":{"virustotal":{"status":"error","reason":"cloudflare challenge"}}})
  self.assertEqual(v["score"],0); self.assertEqual(v["coverage"]["blocked_sources"],["virustotal"])
  self.assertTrue(any("separato dal verdetto" in x for x in v["reasons"]))
 def test_rate_auth(self):
  self.assertEqual(classify_source_outcome("error","429 quota")["outcome"],"error_rate_limit")
  self.assertEqual(classify_source_outcome("ok")["outcome"],"ok")
if __name__=="__main__": unittest.main()
class CodeQLT(unittest.TestCase):
 def test_html_parser(self):
  from osintr.analysis.html_text import html_to_text
  self.assertEqual(html_to_text("<p>a</p><script>x</script> b"),"a b")
 def test_config_perms(self):
  import os,stat,tempfile
  from osintr.config import Config
  with tempfile.TemporaryDirectory() as d:
   c=Config(directory=os.path.join(d,"cfg")); c.save({"K":"v"})
   self.assertEqual(stat.S_IMODE(os.stat(c.path).st_mode),0o600)
