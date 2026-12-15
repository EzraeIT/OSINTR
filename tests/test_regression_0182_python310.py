"""Regressione 0.18.2: compatibilita' sintattica Python 3.10.

Il progetto dichiara ``requires-python = ">=3.10"`` e la CI gira anche su
3.10, ma ``osintr/analysis/verdict.py`` conteneva un backslash dentro
un'espressione f-string: sintassi PEP 701, valida solo da Python 3.12.
Su 3.10/3.11 il modulo non si importava proprio (SyntaxError).

Attenzione: ``ast.parse(..., feature_version=(3, 10))`` da solo NON basta,
perche' il parser 3.12 accetta comunque la grammatica f-string nuova.
Per questo qui si aggiunge un controllo tokenize (token FSTRING_*,
presenti da 3.12) che segnala backslash, riuso delle virgolette esterne
e commenti dentro le espressioni f-string. Su un vero 3.10/3.11 i token
FSTRING_* non esistono, ma li' e' il parser stesso a rifiutare la
sintassi: il test AST resta quindi una prova reale anche su 3.10.
"""

import ast
import io
import pathlib
import token
import tokenize
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE_DIRS = ("osintr", "tests", "scripts")


def _python_files():
    files = []
    for name in SOURCE_DIRS:
        base = ROOT / name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            if "__pycache__" not in path.parts:
                files.append(path)
    return files


def _pep701_issues(path):
    """Backslash/virgolette/commenti in espressioni f-string (solo 3.12+)."""
    if not hasattr(token, "FSTRING_START"):
        return []  # 3.10/3.11: ci pensa il parser vero (test AST sotto)
    issues = []
    stack = []  # ogni f-string aperta: virgoletta esterna + profondita' {}
    with open(path, "rb") as handle:
        tokens = list(tokenize.tokenize(handle.readline))
    for tok in tokens:
        if tok.type == token.FSTRING_START:
            text = tok.string
            quote = text[-3:] if text[-3:] in ("'''", '"""') else text[-1]
            stack.append([quote, 0])
        elif tok.type == token.FSTRING_END:
            if stack:
                stack.pop()
        elif stack:
            quote, depth = stack[-1]
            if tok.type == token.OP and tok.string == "{":
                stack[-1][1] = depth + 1
            elif tok.type == token.OP and tok.string == "}":
                stack[-1][1] = max(0, depth - 1)
            elif depth > 0:
                if "\\" in tok.string:
                    issues.append(
                        f"{path}:{tok.start[0]} backslash in espressione "
                        f"f-string: {tok.string!r}"
                    )
                if tok.type == token.COMMENT:
                    issues.append(
                        f"{path}:{tok.start[0]} commento in espressione f-string"
                    )
                if tok.type == token.STRING and len(quote) == 1:
                    inner = tok.string.lstrip("rRbBuUfF")
                    if inner[:1] == quote:
                        issues.append(
                            f"{path}:{tok.start[0]} virgoletta esterna riusata "
                            f"in espressione f-string: {tok.string!r}"
                        )
    return issues


class Python310SyntaxTests(unittest.TestCase):
    def test_tutti_i_sorgenti_parsano_come_python310(self):
        files = _python_files()
        self.assertGreater(len(files), 100)
        errors = []
        for path in files:
            source = path.read_text(encoding="utf-8")
            try:
                ast.parse(source, filename=str(path), feature_version=(3, 10))
            except SyntaxError as exc:
                errors.append(f"{path}:{exc.lineno} {exc.msg}")
        self.assertEqual(errors, [])

    def test_nessuna_sintassi_pep701_nelle_fstring(self):
        issues = []
        for path in _python_files():
            issues.extend(_pep701_issues(path))
        self.assertEqual(issues, [])

    def test_scanner_pep701_riconosce_il_caso_reale(self):
        # Il caso esatto che rompeva verdict.py su Python 3.10.
        if not hasattr(token, "FSTRING_START"):
            self.skipTest("token FSTRING_* solo da Python 3.12")
        sample = "x = f\"({d.get('a') or 'autorita\\' nazionale'})\"\n"
        issues = []
        stack = []
        for tok in tokenize.tokenize(io.BytesIO(sample.encode()).readline):
            if tok.type == token.FSTRING_START:
                stack.append([tok.string[-1], 0])
            elif tok.type == token.FSTRING_END:
                stack.pop()
            elif stack:
                if tok.type == token.OP and tok.string == "{":
                    stack[-1][1] += 1
                elif tok.type == token.OP and tok.string == "}":
                    stack[-1][1] -= 1
                elif stack[-1][1] > 0 and "\\" in tok.string:
                    issues.append(tok.string)
        self.assertTrue(issues)

    def test_verdict_casp_autorizzato_output_invariato(self):
        from osintr.analysis.verdict import compute_verdict

        report = {
            "target": {"type": "domain", "value": "example.com"},
            "regulators": {"authorized_casp": [{"authority": None}]},
        }
        verdict = compute_verdict(report)
        text = io.StringIO()
        text.write(str(verdict))
        self.assertIn("autorita' nazionale", text.getvalue())


if __name__ == "__main__":
    unittest.main()
