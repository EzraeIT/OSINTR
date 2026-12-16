"""Guard qualita' codice mirato (0.18.34), solo analisi statica sintetica.

Niente refactor rischiosi: questo test blocca solo regressioni oggettive
che un lint di base segnalerebbe (import inutilizzati, except nudi,
default mutabili, confronti con None, definizioni duplicate, pattern
pericolosi) e verifica che tutto il codice resti parsabile con la
grammatica Python 3.10 (compatibilita' iPhone/iSH dichiarata).
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "osintr"


def _py_files(*dirs):
    for d in dirs:
        yield from sorted((ROOT / d).rglob("*.py"))


def _parse(path):
    return ast.parse(path.read_text(encoding="utf-8", errors="ignore"),
                     feature_version=(3, 10))


class TestCodeQuality01834(unittest.TestCase):
    def test_python310_grammar_everywhere(self):
        bad = []
        for path in _py_files("osintr", "tests", "scripts"):
            try:
                _parse(path)
            except SyntaxError as exc:
                bad.append(f"{path.relative_to(ROOT)}:{exc.lineno} {exc.msg}")
        self.assertEqual(bad, [])

    def test_no_objective_lint_regressions(self):
        bad = []
        for path in _py_files("osintr"):
            rel = path.relative_to(ROOT)
            tree = _parse(path)
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    bad.append(f"{rel}:{node.lineno} except nudo")
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defaults = list(node.args.defaults)
                    defaults += [d for d in node.args.kw_defaults if d]
                    for default in defaults:
                        if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                            bad.append(
                                f"{rel}:{node.lineno} default mutabile "
                                f"in {node.name}")
                if isinstance(node, ast.Compare):
                    for op, comp in zip(node.ops, node.comparators):
                        if (isinstance(op, (ast.Eq, ast.NotEq))
                                and isinstance(comp, ast.Constant)
                                and comp.value is None):
                            bad.append(f"{rel}:{node.lineno} confronto == None")
                        if (isinstance(op, (ast.Is, ast.IsNot))
                                and isinstance(comp, ast.Constant)
                                and not isinstance(comp.value, (bool, type(None)))):
                            bad.append(f"{rel}:{node.lineno} is con letterale")
                if isinstance(node, ast.Call):
                    func = node.func
                    if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
                        bad.append(f"{rel}:{node.lineno} {func.id}()")
                    if (isinstance(func, ast.Attribute)
                            and func.attr in ("load", "loads")
                            and isinstance(func.value, ast.Name)
                            and func.value.id == "pickle"):
                        bad.append(f"{rel}:{node.lineno} pickle.{func.attr}")
                    for kw in node.keywords:
                        if (kw.arg in ("shell", "verify")
                                and isinstance(kw.value, ast.Constant)
                                and kw.value.value is (kw.arg == "shell")):
                            bad.append(f"{rel}:{node.lineno} {kw.arg}="
                                       f"{kw.value.value}")
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef)):
                    seen = {}
                    for child in node.body:
                        if isinstance(child, (ast.FunctionDef,
                                              ast.AsyncFunctionDef)):
                            if child.name in seen:
                                bad.append(
                                    f"{rel}:{child.lineno} definizione "
                                    f"duplicata {child.name} "
                                    f"(prima a riga {seen[child.name]})")
                            seen[child.name] = child.lineno
        self.assertEqual(bad, [])

    def test_no_unused_imports_in_package(self):
        bad = []
        for path in _py_files("osintr"):
            if path.name == "__init__.py":
                continue
            rel = path.relative_to(ROOT)
            lines = path.read_text(encoding="utf-8",
                                   errors="ignore").splitlines()
            tree = _parse(path)
            imported = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported[(alias.asname or alias.name).split(".")[0]] \
                            = node.lineno
                elif (isinstance(node, ast.ImportFrom)
                        and node.module != "__future__"):
                    for alias in node.names:
                        if alias.name != "*":
                            imported[alias.asname or alias.name] = node.lineno
            used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            # Nomi riesportati via __all__ contano come usati.
            for node in ast.walk(tree):
                if (isinstance(node, ast.Assign)
                        and any(isinstance(t, ast.Name) and t.id == "__all__"
                                for t in node.targets)):
                    for elt in ast.walk(node.value):
                        if isinstance(elt, ast.Constant) \
                                and isinstance(elt.value, str):
                            used.add(elt.value)
            for name, lineno in imported.items():
                if name in used:
                    continue
                # noqa esplicito sulla riga dell'import: riesporto voluto.
                window = lines[max(0, lineno - 1):lineno + 6]
                if any("noqa" in line for line in window):
                    continue
                bad.append(f"{rel}:{lineno} import inutilizzato {name}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
