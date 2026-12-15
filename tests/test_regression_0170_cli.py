import json,subprocess,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def run(*args):
 return subprocess.run([sys.executable,'-m','osintr',*args],cwd=ROOT,text=True,capture_output=True,timeout=30)
class Cli017(unittest.TestCase):
 def test_new_commands_offline(self):
  for args in [('registries','list'),('risk-datasets','sources'),('doctor-live','list'),('watch','summary'),('risk-datasets','check','Esempio Sconosciuto')]:
   r=run(*args); self.assertEqual(r.returncode,0,(args,r.stdout,r.stderr))
 def test_watch_plan_ish_honest(self):
  r=run('watch','plan','esempio.com','--case-ref','CASO-1','--platform','ish'); self.assertEqual(r.returncode,0,r.stderr); self.assertIn('iSH',r.stdout)
 def test_graph_analyze_path(self):
  import tempfile,os
  data={'nodes':[{'id':'a','label':'A','kind':'domain'},{'id':'b','label':'B','kind':'company'}],'edges':[{'source':'a','target':'b','kind':'cnpj','label':'CNPJ','strength':'strong','provenance':['registro']}]}
  with tempfile.TemporaryDirectory() as d:
   p=os.path.join(d,'g.json'); Path(p).write_text(json.dumps(data))
   self.assertEqual(run('graph','analyze','--file',p).returncode,0)
   r=run('graph','path','--file',p,'A','B'); self.assertEqual(r.returncode,0,r.stderr); self.assertIn('found',r.stdout)
if __name__=='__main__': unittest.main()
