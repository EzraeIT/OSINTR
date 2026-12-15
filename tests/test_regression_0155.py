import time, unittest
from pathlib import Path
from osintr.use_cases.pivot import PivotConfig, PivotEngine, PivotEntity
ROOT=Path(__file__).resolve().parents[1]
class Test0155(unittest.TestCase):
 def test_subdomain_complete_timeout_partial_correlation(self):
  self.assertEqual(PivotConfig().subdomain_timeout,600)
  self.assertEqual(PivotConfig().budget_seconds,3600)
  def scanner(value, typ, partial=None, entity=None):
   if value=='esempio.com':
    return {'target':value,'type':'domain','verdict':{'verdict':'DA VERIFICARE','score':1},'subdomains':{'subdomains':['ce.esempio.com']}}
   partial({'target':value,'type':'domain','source_status':{'dns':{'status':'ok'},'http_fingerprint':{'status':'ok'}},'verdict':{'verdict':'DA VERIFICARE','score':2}})
   time.sleep(2); return {}
  cfg=PivotConfig(depth=1,max_targets=3,budget_seconds=10,target_timeout=0.2,seed_timeout=2,subdomain_timeout=0.2,workers=1,progress_interval=0.05)
  result=PivotEngine(scanner=scanner,config=cfg).run(['esempio.com'])
  node=[n for n in result['nodes'] if n['target']=='ce.esempio.com'][0]
  self.assertEqual(node['status'],'partial'); self.assertTrue(node['is_subdomain']); self.assertEqual(node['scan_mode'],'completa')
  self.assertTrue(any(c['type']=='Sottodominio' and c['strength']=='weak' for c in result['correlations']))
 def test_pins_and_version(self):
  self.assertIn('0.15.5',(ROOT/'CHANGELOG.md').read_text())
  for fn in ('install.sh','pyproject.toml'):
   text=(ROOT/fn).read_text(); self.assertIn('soupsieve>=2.6,<3',text); self.assertIn('python-dateutil>=2.8.1,<4',text)
if __name__=='__main__': unittest.main()
