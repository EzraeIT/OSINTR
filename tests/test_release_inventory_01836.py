"""Guard inventario di rilascio/licenze/dipendenze (0.18.36), sintetico."""
import ast
import re
import unittest
from pathlib import Path

from osintr import __version__
from osintr.doctor import EXTERNAL_TOOLS
from osintr.sources.external_tools import EXTERNAL_TOOL_SPECS

ROOT = Path(__file__).resolve().parents[1]

OPTIONAL_IMPORT_PACKAGES = {
    "reportlab": "reportlab",
    "phonenumbers": "phonenumbers",
    "pypdf": "pypdf",
    "exifread": "exifread",
    "dns": "dnspython",
    "tldextract": "tldextract",
    "bs4": "beautifulsoup4",
    "soupsieve": "soupsieve",
    "dateutil": "python-dateutil",
    "rapidfuzz": "rapidfuzz",
    "networkx": "networkx",
}


def _extras():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = text.split("[project.optional-dependencies]", 1)[1].split(
        "[project.scripts]", 1
    )[0]
    extras = {}
    for name, body in re.findall(r"^([a-z-]+) = \[(.*)\]$", section, re.M):
        extras[name] = [
            re.split(r"[<>=!~;\[]", item)[0].lower()
            for item in re.findall(r'"([^"]+)"', body)
        ]
    return extras


class TestReleaseInventory(unittest.TestCase):
    def test_version_and_license_files_aligned(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        inventory = (ROOT / "RELEASE_INVENTORY.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        guide = (ROOT / "GUIDA.md").read_text(encoding="utf-8")
        self.assertIn(f'version = "{__version__}"', pyproject)
        self.assertIn(f"**{__version__}**", inventory)
        self.assertTrue(changelog.startswith(f"# Changelog\n\n## {__version__} "))
        self.assertIn(f"Versione del progetto: **{__version__}**", guide)
        self.assertIn('license = { text = "MIT" }', pyproject)
        self.assertIn("MIT License", (ROOT / "LICENSE").read_text(encoding="utf-8"))
        self.assertTrue((ROOT / "NOTICE").read_text(encoding="utf-8").strip())

    def test_every_optional_import_is_declared_without_duplicates(self):
        extras = _extras()
        declared = {package for packages in extras.values() for package in packages}
        for name, packages in extras.items():
            self.assertEqual(len(packages), len(set(packages)), name)
        imported = set()
        for path in (ROOT / "osintr").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    imported.add(node.module.split(".")[0])
        for module, package in OPTIONAL_IMPORT_PACKAGES.items():
            if module in imported:
                self.assertIn(package, declared, module)
        self.assertEqual(set(extras["all"]), declared)

    def test_inventory_covers_dependencies_and_external_tools(self):
        inventory = (ROOT / "RELEASE_INVENTORY.md").read_text(encoding="utf-8")
        for packages in _extras().values():
            for package in packages:
                self.assertIn(f"`{package}`", inventory)
        for spec in EXTERNAL_TOOL_SPECS:
            self.assertIn(f"`{spec.binary}`", inventory)
        for key, _description, _remedy in EXTERNAL_TOOLS:
            self.assertIn(f"`{key}`", inventory)
        for marker in (
            "non ha dipendenze obbligatorie",
            "non incorporat",
            "GPL-3.0",
            "GPL-2.0",
            "solo nomi e",
            "dati sintetici",
        ):
            self.assertIn(marker, inventory)

    def test_manifest_ignore_and_docker_context_are_restrictive(self):
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for required in (
            "LICENSE",
            "NOTICE",
            "SECURITY.md",
            "RELEASE_INVENTORY.md",
            "install.sh",
            "recursive-include tests *.py",
            "recursive-include examples",
            "recursive-include .github *.yml",
            "prune .osintr_cache",
            "prune osint_reports",
            "global-exclude *.zip",
        ):
            self.assertIn(required, manifest)
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for required in (".osintr_cache/", "*.zip", "github-export/", "config.json"):
            self.assertIn(required, gitignore)
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        self.assertTrue(dockerignore.startswith("*\n"))
        for required in ("!pyproject.toml", "!LICENSE", "!NOTICE", "!osintr/**"):
            self.assertIn(required, dockerignore)
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY pyproject.toml README.md LICENSE NOTICE ./", dockerfile)

    def test_package_data_declared(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('"osintr.radio" = ["README.md"]', pyproject)
        self.assertTrue((ROOT / "osintr" / "radio" / "README.md").is_file())


if __name__ == "__main__":
    unittest.main()
