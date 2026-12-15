import tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from osintr import cli
from osintr.domain.targets import acquire_targets, classify
from dataclasses import dataclass
@dataclass
class StubRuntime:
 prior_reports_dir: str=''
 workers: int=1
 scan_progress: object=None
 scan_partial: object=None

ROOT=Path(__file__).resolve().parents[1]
class Test0156(unittest.TestCase):
 def args(self,out):
  return SimpleNamespace(output=out,evidence_bundle=True,ai_advanced=True,pdf=None,case_ref='T',analyst='',html_network=None,pdf_ofac=False,no_analyze=False,html=None,export_format=None,depth=1,max_targets=2,budget_seconds=60,target_timeout=None,resume=False)
 def data(self,target):
  return {'target':target,'type':'domain','verdict':{'verdict':'DA VERIFICARE','score':1},'source_status':{}}
 def test_single_and_targets_runtime(self):
  with tempfile.TemporaryDirectory() as out:
   rt=StubRuntime()
   calls=[]
   def scan(rt_,target,*a,**k): calls.append(rt_); return self.data(target.normalized)
   def evidence(rt_,args,target,data): calls.append(rt_); data['evidence_bundle']={'manifest':'m'}
   def ai(rt_,args,data,reports=None,**k): calls.append(rt_); data['ai_insights']={'advanced':{'status':'ok'}}; return data['ai_insights']
   with patch.object(cli,'scan_one',scan),patch.object(cli,'attach_evidence_bundle',evidence),patch.object(cli,'attach_ai_insights',ai),patch.object(cli,'write_report',lambda d,n,o:(f'{o}/x.json',f'{o}/x.txt')),patch.object(cli,'record_case_and_watch',lambda *a:None),patch.object(cli,'wants_graph_exports',lambda a,**k:False):
    cli.run_single_scan(rt,classify(acquire_targets('esempio.com')[0]),self.args(out),False)
    cli.run_network_scan(rt,['esempio.com','altro.example'],None,self.args(out))
   self.assertTrue(calls and all(c is rt for c in calls))
 def test_pivot_runtime_local_defined(self):
  with tempfile.TemporaryDirectory() as out:
   rt=StubRuntime()
   def scan(rt_,target,*a,**k): return self.data(target.normalized)
   with patch.object(cli,'scan_one',scan),patch.object(cli,'attach_evidence_bundle',lambda *a:None),patch.object(cli,'attach_ai_insights',lambda *a,**k:None),patch.object(cli,'write_report',lambda d,n,o:(f'{o}/x.json',f'{o}/x.txt')),patch.object(cli,'record_case_and_watch',lambda *a:None):
    result=cli.run_pivot(rt,['esempio.com'],self.args(out))
   self.assertEqual(result['stats']['scanned_ok'],1)
 def test_no_undefined_local_rt_outside_pivot(self):
  text=(ROOT/'osintr/cli.py').read_text()
  self.assertEqual(text.count('attach_evidence_bundle(local_rt'),1)
  self.assertIn('0.15.6',(ROOT/'CHANGELOG.md').read_text())
if __name__=='__main__': unittest.main()
