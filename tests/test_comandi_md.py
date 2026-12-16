import argparse, re, shlex, unittest
from pathlib import Path
from osintr.cli import build_parser
from osintr.cli_new import build_new_parser
ROOT=Path(__file__).resolve().parents[1]
class ComandiMd(unittest.TestCase):
    def test_comandi_complete_and_examples_parse(self):
        text=(ROOT/'COMANDI.md').read_text()
        self.assertIn('--pdf-ofac',text); self.assertIn('Combinazioni consigliate',text)
        for doc in ('README.md','GUIDA.md','MANIFEST.in'):
            self.assertIn('COMANDI.md',(ROOT/doc).read_text(),doc)
        main=build_parser(); main_flags={f for a in main._actions for f in a.option_strings}
        groups={}
        for a in build_new_parser()._actions:
            if isinstance(a,argparse._SubParsersAction):
                for g,gp in a.choices.items():
                    for b in gp._actions:
                        if isinstance(b,argparse._SubParsersAction): groups[g]=b.choices
        self.assertEqual(sum(len(v) for v in groups.values()),143)
        for g,choices in groups.items():
            for n in choices: self.assertIn(f'`{g} {n}`',text)
        examples=re.findall(r'`(osintr [^`]+)`',text)
        self.assertGreater(len(examples),100)
        for ex in examples:
            parts=shlex.split(ex)
            if len(parts)>2 and parts[1] in groups:
                self.assertIn(parts[2],groups[parts[1]],ex)
                parser=groups[parts[1]][parts[2]]
                flags={f for a in parser._actions for f in a.option_strings}
                for tok in parts[3:]:
                    if tok.startswith('--'): self.assertIn(tok.strip('[]').split('=')[0],flags,ex)
            else:
                for tok in parts[1:]:
                    if tok.startswith('--'): self.assertIn(tok.strip('[]').split('=')[0],main_flags,ex)
        self.assertNotRegex(text,r'(?i)(api[_ -]?key\s*=|gsk_|sk-or-|AIza|MLY\|)')
if __name__=='__main__': unittest.main()
