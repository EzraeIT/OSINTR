"""Test di install.sh: sintassi, idempotenza, fallimenti puliti, wrapper.

Niente rete: l'installazione di reportlab e' saltata (OSINTR_SKIP_PDF=1)
oppure simulata con un python finto, e l'installazione degli strumenti
esterni e' saltata (OSINTR_SKIP_TOOLS=1) tranne nei test dedicati, che
la esercitano con un gestore pacchetti finto o un pip finto. Ogni test
lavora in una directory temporanea con un progetto finto (pacchetto
osintr minimo con --version e --check-keys): il progetto reale non
viene mai toccato.

Tutti i valori usati qui sono fittizi (versione 9.9.9, chiavi finte):
nessuna chiave reale, nessuna rete.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = ROOT / "install.sh"

FAKE_VERSION = "9.9.9"

STUB_INIT = '__version__ = "%s"\nVERSION = __version__\n' % FAKE_VERSION

STUB_MAIN = (
    '"""Entry point del pacchetto finto."""\n\n'
    "import sys\n\n"
    "from .cli import main\n\n"
    'if __name__ == "__main__":\n'
    "    sys.exit(main())\n"
)

STUB_CLI = '''"""CLI finta: solo --version, --check-keys e main_ext."""

import sys


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args:
        print("osintr %s")
        return 0
    if "--check-keys" in args:
        print("- Test: chiave non impostata (FAKE_KEY_NON_REALE)")
        return 0
    print("stub cli")
    return 0


def main_ext(argv=None):
    print("EXT-OK")
    return 0
''' % FAKE_VERSION

# Python finto: delega al python3 reale tranne i casi simulati.
# $1 $2 = "-m venv" -> fallisce (simula venv non creabile, es. iSH senza
# ensurepip); "-m pip" -> fallisce (simula pip assente).
FAKE_PYTHON_VENV_PIP_FAIL = """#!/bin/sh
REAL=__REAL_PYTHON__
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then exit 1; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then exit 1; fi
exec "$REAL" -S "$@"
"""

# Python finto: venv non creabile, pip presente ma "-m pip install"
# fallisce (simula rete non disponibile durante l'installazione).
FAKE_PYTHON_PIP_INSTALL_FAIL = """#!/bin/sh
REAL=__REAL_PYTHON__
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then exit 1; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "install" ]; then exit 1; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then echo "pip 0.0-finto"; exit 0; fi
exec "$REAL" -S "$@"
"""

# Python finto: venv non creabile, ma "-m pip install <pacchetto>"
# "installa" creando un modulo finto con quel nome nella cartella
# corrente (il progetto finto): simula un pip che funziona.
# Eccezioni: il pacchetto sherlock-project fornisce il modulo
# "sherlock_project" (non "sherlock-project", verificato live con
# sherlock-project 0.16.2); theHarvester si installa da URL git
# (git+https://...theHarvester.git@4.10.1) e fornisce il modulo
# "theHarvester": il finto pip crea anche quei moduli, come farebbe
# l'installazione reale.
FAKE_PYTHON_PIP_STUB = """#!/bin/sh
REAL=__REAL_PYTHON__
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then exit 1; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" != "install" ]; then echo "pip 0.0-finto"; exit 0; fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ] && [ "$3" = "install" ]; then
  for _a in "$@"; do _pkg="$_a"; done
  case "$_pkg" in */*) : ;; *) printf 'STUB = 1\\n' > "./${_pkg}.py" ;; esac
  if [ "$_pkg" = "sherlock-project" ]; then printf 'STUB = 1\\n' > "./sherlock_project.py"; fi
  case "$_pkg" in *theHarvester*) mkdir -p ./theHarvester; printf 'STUB = 1\\n' > ./theHarvester/__init__.py; printf 'STUB = 1\\n' > ./theHarvester/__main__.py; _dir=$(dirname "$0"); printf '#!/bin/sh\\necho theHarvester-help\\n' > "$_dir/theHarvester"; chmod +x "$_dir/theHarvester" ;; esac
  exit 0
fi
exec "$REAL" -S "$@"
"""

# Python finto troppo vecchio: ogni controllo di versione fallisce.
FAKE_PYTHON_OLD = """#!/bin/sh
if [ "$1" = "-c" ]; then exit 1; fi
echo "Python 3.9.0"
exit 0
"""


class InstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="osintr-install-")
        self.work = Path(self.tmp.name)
        self.home = self.work / "home"
        self.home.mkdir()
        self.bin = self.work / "bin"
        self.project = self.work / "progetto"
        self._build_fake_project()
        self.env_base = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "OSINTR_BIN": str(self.bin),
            "OSINTR_SKIP_PDF": "1",
            "OSINTR_SKIP_TOOLS": "1",
            "OSINTR_SKIP_LIBS": "1",
            "PYTHONNOUSERSITE": "1",
        }
        # Niente eredita' di variabili che cambierebbero il comportamento.
        for var in ("OSINTR_PYTHON", "PYTHONPATH", "VIRTUAL_ENV"):
            self.env_base.pop(var, None)

    def tearDown(self):
        self.tmp.cleanup()

    # -- aiutanti ------------------------------------------------------

    def _build_fake_project(self):
        pkg = self.project / "osintr"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text(STUB_INIT, encoding="utf-8")
        (pkg / "__main__.py").write_text(STUB_MAIN, encoding="utf-8")
        (pkg / "cli.py").write_text(STUB_CLI, encoding="utf-8")
        shutil.copyfile(INSTALL_SH, self.project / "install.sh")

    def _write_fake_python(self, name, content):
        fake_dir = self.work / "fakebin"
        fake_dir.mkdir(exist_ok=True)
        path = fake_dir / name
        # Delega all'interprete che esegue i test (in CI il 3.10/3.12
        # della matrice) con -S: niente site-packages, cosi' moduli
        # gia' installati (venv locale o runner) non falsano gli esiti;
        # i moduli finti nella cwd del progetto restano visibili.
        content = content.replace("__REAL_PYTHON__", sys.executable)
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)
        return fake_dir

    def _write_fake_cmd(self, name, content):
        fake_dir = self.work / "fakebin"
        fake_dir.mkdir(exist_ok=True)
        path = fake_dir / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)
        return fake_dir

    def _write_stub_modules(self):
        # Moduli finti nella cartella del progetto: il controllo
        # "import <modulo>" li trova via cwd e non deve tentare pip.
        for name in ("phonenumbers", "holehe", "socialscan", "maigret", "sherlock_project"):
            (self.project / f"{name}.py").write_text(
                'STUB = 1\n', encoding="utf-8"
            )
        pkg = self.project / "theHarvester"
        pkg.mkdir(exist_ok=True)
        (pkg / "__init__.py").write_text('STUB = 1\n', encoding="utf-8")
        (pkg / "__main__.py").write_text('STUB = 1\n', encoding="utf-8")

    def _run_installer(self, env_extra=None, cwd=None):
        env = dict(self.env_base)
        for key, value in (env_extra or {}).items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        return subprocess.run(
            ["sh", "install.sh"],
            cwd=str(cwd or self.project),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )

    def _run_cmd(self, argv, env_extra=None):
        env = dict(self.env_base)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            # cwd neutra (senza pacchetto osintr): altrimenti la directory
            # corrente precederebbe PYTHONPATH e ombreggerebbe il finto.
            argv, env=env, cwd=str(self.work), capture_output=True, text=True, timeout=120
        )

    # -- test ----------------------------------------------------------

    def test_syntax_bash_n_and_shellcheck(self):
        res = self._run_cmd(["bash", "-n", str(INSTALL_SH)])
        self.assertEqual(res.returncode, 0, f"bash -n fallito:\n{res.stderr}")
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck non disponibile su questa macchina")
        res = self._run_cmd([shellcheck, "-S", "warning", str(INSTALL_SH)])
        self.assertEqual(res.returncode, 0, f"shellcheck:\n{res.stdout}")

    def test_install_idempotent_and_wrappers_work(self):
        first = self._run_installer()
        self.assertEqual(first.returncode, 0, f"prima installazione fallita:\n{first.stdout}\n{first.stderr}")
        venv_python = self.project / ".venv" / "bin" / "python"
        self.assertTrue(venv_python.is_file(), "venv non creato")
        venv_mtime = venv_python.stat().st_mtime

        second = self._run_installer()
        self.assertEqual(second.returncode, 0, f"seconda installazione fallita:\n{second.stdout}\n{second.stderr}")
        self.assertIn("riuso", second.stdout, "la seconda esecuzione dovrebbe riusare il venv esistente")
        self.assertEqual(
            venv_python.stat().st_mtime, venv_mtime,
            "il venv non deve essere ricreato alla seconda esecuzione",
        )

        wrapper = self.bin / "osintr"
        wrapper_ext = self.bin / "osintr_ext"
        self.assertTrue(wrapper.is_file() and os.access(wrapper, os.X_OK))
        self.assertTrue(wrapper_ext.is_file() and os.access(wrapper_ext, os.X_OK))
        text = wrapper.read_text(encoding="utf-8")
        self.assertIn("-m osintr", text, "il wrapper deve richiamare il modulo osintr")
        self.assertIn(str(self.project), text, "il wrapper deve puntare alla cartella del progetto")
        self.assertIn('"$@"', text, "il wrapper deve inoltrare gli argomenti")

        version = self._run_cmd([str(wrapper), "--version"])
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "osintr " + FAKE_VERSION)

        check = self._run_cmd([str(wrapper), "--check-keys"])
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn("FAKE_KEY_NON_REALE", check.stdout)

        ext = self._run_cmd([str(wrapper_ext)])
        self.assertEqual(ext.returncode, 0, ext.stderr)
        self.assertIn("EXT-OK", ext.stdout)

        # La cartella dei comandi non e' nel PATH del test: lo script deve dirlo.
        self.assertIn("non è nel PATH", first.stdout)

    def test_fails_cleanly_without_suitable_python(self):
        fake_dir = self._write_fake_python("python3", FAKE_PYTHON_OLD)
        self._write_fake_python("python", FAKE_PYTHON_OLD)
        env = {
            "PATH": f"{fake_dir}:/usr/bin:/bin",
            "OSINTR_BIN": None,
        }
        res = self._run_installer(env_extra=env)
        self.assertNotEqual(res.returncode, 0, "senza Python adatto deve fallire")
        combined = res.stdout + res.stderr
        self.assertIn("Python 3.10", combined, "deve dire che serve Python 3.10+")
        self.assertNotIn("Traceback", combined, "mai traceback: solo un messaggio chiaro")
        self.assertFalse((self.bin / "osintr").exists(), "non deve installare nulla se Python manca")

    def test_fails_cleanly_when_project_layout_missing(self):
        empty = self.work / "vuota"
        empty.mkdir()
        shutil.copyfile(INSTALL_SH, empty / "install.sh")
        res = self._run_installer(cwd=empty)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("osintr/", res.stdout + res.stderr)
        self.assertNotIn("Traceback", res.stdout + res.stderr)

    def test_venv_failure_falls_back_to_system_python(self):
        fake_dir = self._write_fake_python("python3", FAKE_PYTHON_VENV_PIP_FAIL)
        env = {"PATH": f"{fake_dir}:/usr/bin:/bin"}
        res = self._run_installer(env_extra=env)
        self.assertEqual(res.returncode, 0, f"deve ripiegare sul Python di sistema:\n{res.stdout}\n{res.stderr}")
        self.assertIn("Non sono riuscito a creare l'ambiente virtuale", res.stdout)
        self.assertFalse((self.project / ".venv").exists(), "il venv fallito non deve restare a meta'")
        version = self._run_cmd([str(self.bin / "osintr"), "--version"])
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "osintr " + FAKE_VERSION)

    def test_missing_pip_warns_but_install_continues(self):
        # Venv non creabile (cosi' PYBIN resta il python finto) e pip
        # assente: deve avvisare che i PDF non saranno disponibili e
        # continuare comunque, senza tentare la rete.
        fake_dir = self._write_fake_python("python3", FAKE_PYTHON_VENV_PIP_FAIL)
        env = {"PATH": f"{fake_dir}:/usr/bin:/bin", "OSINTR_SKIP_PDF": None}
        res = self._run_installer(env_extra=env)
        self.assertEqual(res.returncode, 0, f"senza pip deve comunque installare:\n{res.stdout}\n{res.stderr}")
        self.assertIn("pip non è disponibile", res.stdout)
        self.assertIn("PDF non saranno disponibili", res.stdout)
        version = self._run_cmd([str(self.bin / "osintr"), "--version"])
        self.assertEqual(version.returncode, 0)

    def test_reportlab_already_present_skips_pip(self):
        # Modulo reportlab finto nella cartella del progetto: il controllo
        # "import reportlab" lo trova via cwd e non deve tentare pip.
        (self.project / "reportlab.py").write_text(
            'Version = "finto"\n', encoding="utf-8"
        )
        env = {"OSINTR_SKIP_PDF": None}
        res = self._run_installer(env_extra=env)
        self.assertEqual(res.returncode, 0, f"installazione fallita:\n{res.stdout}\n{res.stderr}")
        self.assertIn("reportlab è già presente", res.stdout)

    def test_tools_already_present_skip_install(self):
        # whois finto nel PATH e librerie finte nel progetto: lo script
        # deve dire che sono gia' presenti e non tentare alcuna
        # installazione (niente "Installo ...", niente pip, niente apk).
        fake_dir = self._write_fake_cmd("whois", "#!/bin/sh\nexit 0\n")
        self._write_fake_cmd("theHarvester", "#!/bin/sh\necho help\n")
        self._write_stub_modules()
        env = {
            "PATH": f"{fake_dir}:/usr/bin:/bin",
            "OSINTR_SKIP_TOOLS": None,
        }
        res = self._run_installer(env_extra=env)
        self.assertEqual(res.returncode, 0, f"installazione fallita:\n{res.stdout}\n{res.stderr}")
        for name in ("whois", "phonenumbers", "holehe", "socialscan", "maigret", "sherlock_project", "theHarvester"):
            self.assertIn(f"{name} è già presente", res.stdout)
        self.assertNotIn("Installo phonenumbers", res.stdout)
        self.assertNotIn("Installo holehe", res.stdout)
        self.assertNotIn("Installo socialscan", res.stdout)
        self.assertNotIn("Installo maigret", res.stdout)
        self.assertNotIn("Installo sherlock-project", res.stdout)
        self.assertNotIn("Installo theHarvester", res.stdout)
        self.assertNotIn("Installo whois", res.stdout)

    def test_tools_install_failure_warns_and_continues(self):
        # Niente whois, gestore pacchetti che fallisce subito e pip
        # assente: deve avvisare in italiano per ogni strumento e
        # completare comunque l'installazione dei comandi.
        fake_dir = self._write_fake_python("python3", FAKE_PYTHON_PIP_INSTALL_FAIL)
        self._write_fake_cmd("apt-get", "#!/bin/sh\nexit 1\n")
        self._write_fake_cmd("sudo", "#!/bin/sh\nexit 1\n")
        env = {
            "PATH": f"{fake_dir}:/usr/bin:/bin",
            "OSINTR_SKIP_TOOLS": None,
        }
        res = self._run_installer(env_extra=env)
        self.assertEqual(res.returncode, 0, f"senza strumenti deve comunque installare:\n{res.stdout}\n{res.stderr}")
        self.assertIn("La ricerca WHOIS sarà disattivata", res.stdout)
        for name in ("phonenumbers", "holehe", "socialscan", "maigret", "sherlock-project"):
            self.assertIn(f"Non sono riuscito a installare {name}", res.stdout)
        # theHarvester si installa da URL git: il messaggio riporta l'URL.
        self.assertIn(
            "Non sono riuscito a installare git+https://github.com/laramies/theHarvester.git@4.10.1",
            res.stdout,
        )
        self.assertIn("Installazione completata", res.stdout)
        version = self._run_cmd([str(self.bin / "osintr"), "--version"])
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "osintr " + FAKE_VERSION)

    def test_whois_install_via_fake_apk_is_idempotent(self):
        # apk finto: crea un binario whois finto nella stessa cartella
        # e registra ogni chiamata. Al secondo lancio whois esiste
        # gia' e apk non deve essere richiamato di nuovo.
        fake_dir = self.work / "fakebin"
        fake_dir.mkdir(exist_ok=True)
        apk_log = fake_dir / "apk.log"
        apk = fake_dir / "apk"
        apk.write_text(
            "#!/bin/sh\n"
            f'echo "apk $@" >> "{apk_log}"\n'
            f'printf \'#!/bin/sh\\nexit 0\\n\' > "{fake_dir / "whois"}"\n'
            f'chmod +x "{fake_dir / "whois"}"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        apk.chmod(0o755)
        self._write_fake_cmd("theHarvester", "#!/bin/sh\necho help\n")
        self._write_stub_modules()
        env = {
            "PATH": f"{fake_dir}:/usr/bin:/bin",
            "OSINTR_SKIP_TOOLS": None,
        }
        first = self._run_installer(env_extra=env)
        self.assertEqual(first.returncode, 0, f"prima installazione fallita:\n{first.stdout}\n{first.stderr}")
        self.assertIn("whois installato", first.stdout)
        self.assertTrue((fake_dir / "whois").is_file(), "apk finto doveva creare il binario whois")

        second = self._run_installer(env_extra=env)
        self.assertEqual(second.returncode, 0, f"seconda installazione fallita:\n{second.stdout}\n{second.stderr}")
        self.assertIn("whois è già presente", second.stdout)
        calls = apk_log.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(calls), 1, f"apk doveva essere chiamato una sola volta, chiamate: {calls}")

    def test_pip_tools_install_via_fake_pip(self):
        # Venv non creabile (ripiego sul python finto) e pip finto che
        # "installa" creando moduli finti: lo script deve installare le
        # tre librerie e poi trovarle importabili.
        fake_dir = self._write_fake_python("python3", FAKE_PYTHON_PIP_STUB)
        self._write_fake_cmd("whois", "#!/bin/sh\nexit 0\n")
        env = {
            "PATH": f"{fake_dir}:/usr/bin:/bin",
            "OSINTR_SKIP_TOOLS": None,
            "OSINTR_SKIP_LIBS": None,
        }
        res = self._run_installer(env_extra=env)
        self.assertEqual(res.returncode, 0, f"installazione fallita:\n{res.stdout}\n{res.stderr}")
        for name in ("phonenumbers", "holehe", "socialscan", "maigret", "sherlock-project"):
            self.assertIn(f"{name} installato", res.stdout)
            self.assertTrue((self.project / f"{name}.py").is_file(), f"pip finto doveva creare {name}.py")
        # theHarvester si installa da URL git: il messaggio riporta l'URL,
        # il modulo creato e' pacchetto theHarvester.
        self.assertIn("theHarvester.git@4.10.1 installato", res.stdout)
        self.assertTrue((self.project / "theHarvester" / "__main__.py").is_file(), "pip finto doveva creare pacchetto theHarvester")
        version = self._run_cmd([str(self.bin / "osintr"), "--version"])
        self.assertEqual(version.returncode, 0, version.stderr)
        self.assertEqual(version.stdout.strip(), "osintr " + FAKE_VERSION)


if __name__ == "__main__":
    unittest.main()
