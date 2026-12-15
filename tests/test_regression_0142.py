import time, unittest
from osintr.use_cases.pivot import PivotConfig, PivotEngine, render_pivot_tree

class Regression0142(unittest.TestCase):
    def test_seed_timeout_default_600_child_240(self):
        c=PivotConfig(); self.assertEqual(c.seed_timeout,600); self.assertEqual(c.target_timeout,240)
    def test_slow_seed_partial_and_progress(self):
        messages=[]; persisted=[]
        def scanner(value, typ, partial):
            partial({"target":value,"type":typ,"source_status":{"whois":{"status":"ok"}},"verdict":{"verdict":"SOSPETTO","score":45,"reasons":["fixture"]},"http_fingerprint":{"emails_found":["info@esempio.com"]}})
            time.sleep(1)
            return {"target":value,"type":typ,"verdict":{"verdict":"PULITO","score":0}}
        eng=PivotEngine(scanner=scanner,config=PivotConfig(depth=0,max_targets=1,seed_timeout=0.25,target_timeout=0.1,progress_interval=0.05,workers=1),progress=messages.append,persist_scan=lambda v,d: persisted.append(d) or {"report_json":"x.json"})
        out=eng.run(["cripto-esempio.com"])
        self.assertEqual(out["nodes"][0]["status"],"partial")
        self.assertEqual(out["stats"]["scanned_partial"],1); self.assertEqual(out["stats"]["scanned_error"],0)
        self.assertEqual(out["network_verdict"]["verdict"],"SOSPETTO")
        self.assertTrue(persisted[0]["verdict"]["provisional"])
        self.assertTrue(any("scansione in corso" in m and "fonti completate" in m for m in messages))
        self.assertIn("1 parziali",render_pivot_tree(out))
    def test_timeout_without_partial_is_error(self):
        eng=PivotEngine(scanner=lambda v,t: time.sleep(1),config=PivotConfig(depth=0,max_targets=1,seed_timeout=0.1,progress_interval=0.05,workers=1))
        out=eng.run(["esempio.com"]); self.assertEqual(out["nodes"][0]["status"],"error")
if __name__=="__main__": unittest.main()
