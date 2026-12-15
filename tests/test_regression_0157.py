import re, unittest
import osintr
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
class Regression0157(unittest.TestCase):
    def test_theharvester_fallback_playwright(self):
        s=(ROOT/"install.sh").read_text(encoding="utf-8")
        self.assertIn("playwright>=1.58,<2",s)
        self.assertIn("--no-deps",s)
        self.assertIn("import theHarvester.__main__",s)
        self.assertIn("--help",s)
        self.assertNotIn("playwright==1.58.0\"",s)
        for dep in ("aiodns", "aiohttp", "lxml", "ujson", "uvloop", "censys", "shodan"):
            self.assertIn(dep,s)
    def test_version_and_pins(self):
        self.assertIn(f'__version__ = "{osintr.__version__}"',(ROOT/"osintr/__init__.py").read_text())
        py=(ROOT/"pyproject.toml").read_text()
        self.assertIn(f'version = "{osintr.__version__}"',py)
        self.assertIn("soupsieve>=2.6,<3",py)
        self.assertIn("python-dateutil>=2.8.1,<4",py)
if __name__=="__main__": unittest.main()
