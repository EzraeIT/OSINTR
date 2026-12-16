"""Orchestrazione di strumenti esterni OSINT/pentest gia' installati.

Questo modulo NON installa nulla e non contiene copie dei tool: rileva
binari noti nel PATH, li esegue con comandi prudenti e senza shell, e
normalizza l'output in entita'/finding con la stessa forma del resto
di osintr (``code/severity/confidence/kind/area/basis/params``).

Regole oneste e di sicurezza:

- gli strumenti "attivi" (katana, nuclei, nmap, ffuf, gobuster,
  wpscan) inviano traffico di scansione al target: senza
  ``authorized_active=True`` non vengono eseguiti in alcun modo, neppure
  per il probe di versione. Vedi ``ACTIVE_WARNING``;
- i segreti trovati da trufflehog/gitleaks non escono mai in chiaro:
  si riportano solo detector/regola e file, mai il valore, e non si
  fa nessuna verifica live del segreto (``--no-verification``);
- finding di rischio solo per i codici EXT_* documentati qui sotto:
  il resto e' entita'/record informativo, nessun rischio inventato;
- target validati con regex prudenti prima di costruire il comando
  (niente shell, niente metacaratteri, niente flag injection);
- output troncato a 2 MB, timeout (probe versione incluso) con
  uccisione del gruppo di processi, cwd temporanea vuota, limiti
  rlimit dove disponibili e ambiente senza segreti della shell;
- rilevamento: gli attivi non vengono eseguiti neppure per il probe
  di versione senza ``authorized_active=True``; binari cercati solo
  in directory PATH assolute (mai cwd/relative);
- target IP privati/locali solo per strumenti attivi autorizzati:
  i passivi non devono diventare un canale SSRF verso la LAN.

Limite dichiarato: i comandi sono costruiti dalla documentazione dei
tool e testati offline con eseguibili finti; su una macchina senza i
tool installati non sono verificati dal vivo e versioni diverse
possono cambiare flag/formati di output. In quel caso il risultato e'
``errore``/``records: 0`` con la nota, mai un crash.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shutil
import signal
import subprocess  # nosec B404 - esecuzione senza shell, argv validati
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

try:  # ambiente sanitizzato condiviso con gli altri sottoprocessi
    from .process_runner import sanitized_subprocess_env
except Exception:  # pragma: no cover - fallback se il modulo cambia
    def sanitized_subprocess_env() -> dict[str, str]:  # pragma: no cover
        markers = ("API_KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
        return {
            k: v for k, v in os.environ.items()
            if not k.upper().startswith("OSINTR_")
            and not any(m in k.upper() for m in markers)
        }


ACTIVE_WARNING = (
    "AVVERTENZA LEGALE: gli strumenti attivi inviano traffico di "
    "scansione al target e vanno usati solo su sistemi propri o con "
    "autorizzazione esplicita del proprietario; l'uso non autorizzato "
    "puo' costituire reato (in Italia, accesso abusivo a sistema "
    "informatico, art. 615-ter c.p.). Strumento non eseguito."
)

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_TOOL_TIMEOUT_SECONDS = 3600.0
_MAX_ENTITIES = 500
_MAX_FINDINGS = 200

# Porte la cui esposizione pubblica merita una segnalazione (EXT_*).
RISKY_PORTS = frozenset({21, 23, 445, 3306, 5432, 6379, 27017, 3389})

_WORDLISTS = (
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
)


@dataclass(frozen=True)
class ToolSpec:
    """Specifica statica di uno strumento esterno supportato."""

    key: str
    binary: str
    label: str
    category: str  # "passivo" | "attivo"
    targets: tuple[str, ...]  # domain|username|url|file|repo
    description: str
    install_hint: str


EXTERNAL_TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "subfinder", "subfinder", "Subfinder (ProjectDiscovery)",
        "passivo", ("domain",),
        "Enumerazione passiva di sottodomini da fonti pubbliche.",
        "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    ),
    ToolSpec(
        "httpx", "httpx", "httpx (ProjectDiscovery)",
        "passivo", ("domain", "url"),
        "Probe HTTP singolo: stato, titolo e tecnologie rilevate.",
        "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest "
        "(non il pacchetto Python httpx)",
    ),
    ToolSpec(
        "dnsx", "dnsx", "dnsx (ProjectDiscovery)",
        "passivo", ("domain",),
        "Risoluzione DNS del dominio con output sintetico.",
        "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    ),
    ToolSpec(
        "katana", "katana", "Katana (ProjectDiscovery)",
        "attivo", ("domain", "url"),
        "Crawling attivo del sito, profondita' limitata a 1.",
        "go install -v github.com/projectdiscovery/katana/cmd/katana@latest",
    ),
    ToolSpec(
        "nuclei", "nuclei", "Nuclei (ProjectDiscovery)",
        "attivo", ("domain", "url"),
        "Scan attivo con template, solo severita' medium e superiori, "
        "rate limit basso.",
        "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest "
        "e poi nuclei -update-templates",
    ),
    ToolSpec(
        "amass", "amass", "OWASP Amass",
        "passivo", ("domain",),
        "Enumerazione passiva di sottodomini (modalita' -passive).",
        "go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest",
    ),
    ToolSpec(
        "bbot", "bbot", "BBOT",
        "passivo", ("domain",),
        "Ricognizione passiva con preset 'passive'.",
        "pipx install bbot",
    ),
    ToolSpec(
        "gowitness", "gowitness", "gowitness",
        "passivo", ("domain", "url"),
        "Screenshot/metadati di una pagina; screenshot non garantito "
        "(richiede un browser headless funzionante).",
        "go install -v github.com/sensepost/gowitness@latest",
    ),
    ToolSpec(
        "trufflehog", "trufflehog", "TruffleHog",
        "passivo", ("repo",),
        "Ricerca di segreti in un repository GitHub pubblico, senza "
        "verifica live dei segreti trovati.",
        "installa da github.com/trufflesecurity/trufflehog/releases",
    ),
    ToolSpec(
        "gitleaks", "gitleaks", "Gitleaks",
        "passivo", ("file", "repo"),
        "Ricerca di segreti in una directory locale (mai valori in "
        "chiaro nel report).",
        "installa da github.com/gitleaks/gitleaks/releases o brew install gitleaks",
    ),
    ToolSpec(
        "nmap", "nmap", "Nmap",
        "attivo", ("domain",),
        "Scan attivo delle 100 porte piu' comuni, timing prudente (-T3).",
        "apt install nmap oppure brew install nmap",
    ),
    ToolSpec(
        "wafw00f", "wafw00f", "WAFW00F",
        "passivo", ("domain", "url"),
        "Rilevamento di un eventuale WAF davanti al sito.",
        "pipx install wafw00f",
    ),
    ToolSpec(
        "whatweb", "whatweb", "WhatWeb",
        "passivo", ("domain", "url"),
        "Fingerprint delle tecnologie web del sito.",
        "apt install whatweb",
    ),
    ToolSpec(
        "ffuf", "ffuf", "ffuf",
        "attivo", ("domain", "url"),
        "Fuzzing attivo di percorsi web con wordlist locale nota, "
        "rate limit basso.",
        "go install -v github.com/ffuf/ffuf/v2@latest",
    ),
    ToolSpec(
        "gobuster", "gobuster", "Gobuster",
        "attivo", ("domain", "url"),
        "Enumerazione attiva di directory con wordlist locale nota.",
        "go install -v github.com/OJ/gobuster/v3@latest",
    ),
    ToolSpec(
        "wpscan", "wpscan", "WPScan",
        "attivo", ("domain", "url"),
        "Scan attivo di un sito WordPress (vulnerabilita' note).",
        "gem install wpscan",
    ),
    ToolSpec(
        "exiftool", "exiftool", "ExifTool",
        "passivo", ("file",),
        "Metadati EXIF di un file locale.",
        "apt install libimage-exiftool-perl oppure brew install exiftool",
    ),
    ToolSpec(
        "sherlock", "sherlock", "Sherlock",
        "passivo", ("username",),
        "Ricerca di profili pubblici con lo stesso username.",
        "pipx install sherlock-project",
    ),
    ToolSpec(
        "maigret", "maigret", "Maigret",
        "passivo", ("username",),
        "Ricerca di profili pubblici con lo stesso username.",
        "pipx install maigret",
    ),
    ToolSpec(
        "theharvester", "theHarvester", "theHarvester",
        "passivo", ("domain",),
        "Raccolta passiva di host ed email da crt.sh.",
        "sh install.sh (theHarvester 4.10.1 da GitHub, fallback Playwright compatibile)",
    ),
)

SPECS_BY_KEY: dict[str, ToolSpec] = {spec.key: spec for spec in EXTERNAL_TOOL_SPECS}

ACTIVE_TOOLS: frozenset[str] = frozenset(
    spec.key for spec in EXTERNAL_TOOL_SPECS if spec.category == "attivo"
)

# Preset passivo adatto a un dominio: nessuna scansione attiva.
PASSIVE_PRESET_TOOLS: tuple[str, ...] = (
    "subfinder", "httpx", "dnsx", "amass",
    "bbot", "wafw00f", "whatweb", "theharvester",
)

# Flag di versione per tool (verificati dalla documentazione; se il
# probe non produce output utile la versione resta None).
_VERSION_FLAGS: dict[str, tuple[str, ...]] = {
    "subfinder": ("-version",),
    "httpx": ("-version",),
    "dnsx": ("-version",),
    "katana": ("-version",),
    "nuclei": ("-version",),
    "amass": ("-version",),
    "bbot": ("--version",),
    "gowitness": ("version",),
    "trufflehog": ("--version",),
    "gitleaks": ("version",),
    "nmap": ("--version",),
    "wafw00f": ("--version",),
    "whatweb": ("--version",),
    "ffuf": ("-V",),
    "gobuster": ("version",),
    "wpscan": ("--version",),
    "exiftool": ("-ver",),
    "sherlock": ("--version",),
    "maigret": ("--version",),
    "theharvester": ("--version",),
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_GITHUB_REPO_RE = re.compile(
    r"^https://github\.com/[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/"
    r"[A-Za-z0-9._-]{1,100}?(?:\.git)?/?$"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN[^-]*PRIVATE KEY-----.*?-----END[^-]*PRIVATE KEY-----", re.S),
     "[chiave privata redatta]"),
    (re.compile(r"\bsk-(?:live|test|proj|ant)?-?[A-Za-z0-9_\-]{16,}\b"),
     "[segreto redatto]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
     "[segreto redatto]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[segreto redatto]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[segreto redatto]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[segreto redatto]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"),
     "[token redatto]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [redatto]"),
    (re.compile(
        r"(?i)\b(api[_-]?key|apikey|secret|password|passwd|pwd|token|"
        r"access[_-]?token|auth[_-]?token|private[_-]?key|sessionid|"
        r"authorization|cookie)\b(\s*[:=]\s*)(\S+)"
    ), r"\1\2[redatto]"),
    # Credenziali dentro un URL: https://utente:password@host
    (re.compile(r"(https?://)[^/@\s:]+:[^/@\s]+@"), r"\1[redatto]@"),
)


def redact_text(value: Any, limit: int = 600) -> str:
    """Maschera token/chiavi/password in una stringa (summary/comandi)."""
    text = _ANSI_RE.sub("", str(value if value is not None else ""))
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = text.strip()
    if len(text) > limit:
        text = text[: max(0, limit - 1)].rstrip() + "…"
    return text


# ---------------------------------------------------------------------------
# Rilevamento
# ---------------------------------------------------------------------------

def _child_env(path_env: str | None) -> dict[str, str]:
    """Ambiente sanitizzato; PATH ristretto ma con fallback di sistema.

    Il binario viene eseguito con percorso assoluto, quindi il PATH del
    figlio serve solo ai suoi eventuali helper/shebang: se ``path_env``
    e' dato lo si mette per primo e si accoda il PATH corrente.
    """
    env = sanitized_subprocess_env()
    if path_env is not None:
        # Solo directory assolute: una entry relativa/vuota farebbe
        # risolvere helper del tool dalla cwd (binari piantati).
        entries = [
            entry for entry in path_env.split(os.pathsep)
            if entry and os.path.isabs(entry)
        ]
        current = [
            entry for entry in env.get("PATH", "").split(os.pathsep)
            if entry and os.path.isabs(entry)
        ]
        env["PATH"] = os.pathsep.join(dict.fromkeys(entries + current))
    env.setdefault("NO_COLOR", "1")
    env.setdefault("TERM", "dumb")
    return env


def _which(spec: ToolSpec, path_env: str | None) -> str | None:
    # Solo directory assolute: PATH con "." o entry relative farebbe
    # eseguire un binario piantato nella cwd con il nome del tool.
    search = path_env if path_env is not None else os.environ.get("PATH", "")
    absolute_entries = [
        entry for entry in search.split(os.pathsep)
        if entry and os.path.isabs(entry)
    ]
    found = shutil.which(
        spec.binary, path=os.pathsep.join(absolute_entries) or None
    )
    if found and os.path.isabs(found):
        return found
    if path_env is None:
        # Fallback: eseguibile accanto all'interprete Python (venv/pipx
        # spesso non sono nel PATH della shell che lancia osintr).
        beside = os.path.join(
            os.path.dirname(os.path.abspath(sys.executable)), spec.binary
        )
        for candidate in (beside, beside + ".exe"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def _run_bounded(
    argv: Sequence[str],
    *,
    timeout: float,
    path_env: str | None = None,
) -> dict[str, Any]:
    """Esegue argv senza shell: timeout con kill del gruppo, output cap.

    Restituisce dict con returncode/stdout/stderr/timed_out/error/
    truncated. Non solleva mai per errori del processo figlio.
    """
    result: dict[str, Any] = {
        "returncode": None, "stdout": "", "stderr": "",
        "timed_out": False, "error": None, "truncated": False,
    }
    if not math.isfinite(timeout) or timeout <= 0:
        result["error"] = "timeout non valido"
        return result
    timeout = min(float(timeout), MAX_TOOL_TIMEOUT_SECONDS)

    def _limits() -> None:  # pragma: no cover - eseguito nel figlio
        try:
            import resource

            cpu = max(1, int(timeout) + 5)
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            fsize = 64 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
            resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
        except Exception:
            pass

    # cwd temporanea vuota: il tool non legge config dalla cwd utente
    # ne' vi lascia file di output (screenshot, report, db).
    work = tempfile.TemporaryDirectory(prefix="osintr-tool-")
    try:
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": _child_env(path_env),
            "cwd": work.name,
            "start_new_session": (os.name == "posix"),
            "close_fds": True,
        }
        if os.name == "posix":
            popen_kwargs["preexec_fn"] = _limits
        proc = subprocess.Popen(  # nosec B603 - argv validati, niente shell
            list(argv), **popen_kwargs
        )
    except OSError as exc:
        work.cleanup()
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    buffers: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
    sizes = {"stdout": 0, "stderr": 0}

    def drain(stream: Any, name: str) -> None:
        # Legge fino a EOF tenendo solo i primi MAX_OUTPUT_BYTES: il
        # resto viene scartato ma drenato, cosi' il figlio non si
        # blocca su pipe piena e la memoria resta limitata.
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                if sizes[name] < MAX_OUTPUT_BYTES:
                    keep = chunk[: MAX_OUTPUT_BYTES - sizes[name]]
                    buffers[name].append(keep)
                    sizes[name] += len(keep)
                    if len(keep) < len(chunk):
                        result["truncated"] = True
                else:
                    result["truncated"] = True
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    threads = [
        threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for thread in threads:
        thread.start()
    try:
        proc.wait(timeout=max(0.05, float(timeout)))
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        _kill_group(proc)
    except Exception as exc:  # mai propagare errori del runner
        result["error"] = f"{type(exc).__name__}: {exc}"
        _kill_group(proc)
    for thread in threads:
        thread.join(timeout=2.0)
    result["returncode"] = proc.returncode
    result["stdout"] = b"".join(buffers["stdout"]).decode("utf-8", "replace")
    result["stderr"] = b"".join(buffers["stderr"]).decode("utf-8", "replace")
    work.cleanup()
    return result


def _kill_group(proc: "subprocess.Popen[bytes]") -> None:
    if os.name == "posix":
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                break
            try:
                proc.wait(timeout=1.0)
                return
            except subprocess.TimeoutExpired:
                continue
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except Exception:
        pass


def _version_line(output: str) -> str | None:
    """Prima riga utile (preferendo quella con un numero di versione)."""
    lines = []
    for raw in _ANSI_RE.sub("", output).splitlines():
        line = raw.strip().strip("[]")
        if line and any(ch.isalnum() for ch in line):
            lines.append(line)
        if len(lines) >= 10:
            break
    if not lines:
        return None
    for line in lines:
        if re.search(r"\d+\.\d+", line):
            return redact_text(line, 120)
    return redact_text(lines[0], 120)


def _probe_version(
    spec: ToolSpec, path: str, timeout: float, path_env: str | None
) -> tuple[str | None, str]:
    """(versione, output grezzo minuscolo) dal probe; mai eccezioni."""
    raw_all = ""
    for flag in _VERSION_FLAGS.get(spec.key, ("--version",)):
        outcome = _run_bounded([path, flag], timeout=timeout, path_env=path_env)
        raw = f"{outcome['stdout']}\n{outcome['stderr']}"
        raw_all += raw.lower()
        version = _version_line(raw)
        if version:
            return version, raw_all
    return None, raw_all


def _detect_one(
    spec: ToolSpec,
    path_env: str | None,
    version_timeout: float,
    *,
    probe: bool = True,
) -> dict[str, Any]:
    path = _which(spec, path_env)
    entry: dict[str, Any] = {
        "key": spec.key,
        "label": spec.label,
        "category": spec.category,
        "present": False,
        "path": path,
        "version": None,
        "description": spec.description,
        "install_hint": spec.install_hint,
        "note": "",
    }
    if not path:
        entry["note"] = "non trovato nel PATH"
        return entry
    if not probe:
        entry["present"] = True
        return entry
    version, raw = _probe_version(spec, path, version_timeout, path_env)
    if spec.key == "httpx":
        # Omonimo pericoloso: il pacchetto Python httpx installa un
        # comando "httpx" che non e' quello di ProjectDiscovery.
        if "projectdiscovery" in raw or "current version" in raw:
            entry["present"] = True
            entry["version"] = version
            return entry
        if "httpx command line client" not in raw and "pip install" not in raw:
            # Ambiguo: prova anche l'help prima di decidere.
            outcome = _run_bounded(
                [path, "--help"], timeout=version_timeout, path_env=path_env
            )
            raw += f"{outcome['stdout']}\n{outcome['stderr']}".lower()
            if "projectdiscovery" in raw or "current version" in raw:
                entry["present"] = True
                entry["version"] = version
                return entry
        if "httpx command line client" in raw or "pip install" in raw:
            entry["note"] = (
                "il comando httpx trovato e' quello del pacchetto "
                "Python httpx, non httpx di ProjectDiscovery: "
                "considerato assente"
            )
        else:
            entry["note"] = (
                "non e' stato possibile confermare che il comando "
                "httpx sia quello di ProjectDiscovery: considerato "
                "assente per prudenza"
            )
        return entry
    entry["present"] = True
    entry["version"] = version
    return entry


def detect_external_tools(
    path_env: str | None = None,
    version_timeout: float = 5.0,
    *,
    authorized_active: bool = False,
) -> list[dict[str, Any]]:
    """Rileva tutti gli strumenti noti: presenza, percorso, versione.

    Con ``path_env`` la ricerca e' limitata a quel PATH; senza, si usa
    il PATH corrente con fallback all'eseguibile accanto a
    ``sys.executable``. Gli strumenti attivi NON vengono eseguiti
    neppure per il probe di versione senza ``authorized_active=True``:
    per loro presenza dal solo percorso, versione ``None`` con nota.
    Non solleva mai eccezioni.
    """
    if not math.isfinite(version_timeout) or version_timeout <= 0:
        version_timeout = 5.0
    version_timeout = min(float(version_timeout), 30.0)
    detected = []
    for spec in EXTERNAL_TOOL_SPECS:
        if spec.category == "attivo" and not authorized_active:
            entry = _detect_one(spec, path_env, version_timeout, probe=False)
            if entry["present"]:
                entry["note"] = (
                    "strumento attivo: probe di versione non eseguito "
                    "senza autorizzazione esplicita"
                )
            detected.append(entry)
        else:
            detected.append(_detect_one(spec, path_env, version_timeout))
    return detected


# ---------------------------------------------------------------------------
# Costruzione comandi
# ---------------------------------------------------------------------------

def _valid_domain(value: str) -> str | None:
    domain = value.strip().lower().rstrip(".")
    if _DOMAIN_RE.match(domain):
        return domain
    return None


_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")


def _host_is_local(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not address.is_global


def _valid_url(value: str, *, allow_private: bool = False) -> str | None:
    url = value.strip()
    if not url or any(ch in url for ch in " \t\r\n\"'`$;|<>\\"):
        return None
    try:
        parsed = urlparse(url)
        port = parsed.port  # solleva se la porta non e' valida
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None  # credenziali nell'URL: mai in un comando/report
    host = parsed.hostname.lower()
    if not _valid_domain(host) and not re.match(
        r"^(?:\d{1,3}\.){3}\d{1,3}$", host
    ):
        return None
    if _host_is_local(host) and not allow_private:
        return None
    _ = port
    return url


def build_command(
    spec: ToolSpec | str,
    target: str,
    target_type: str,
    *,
    allow_private: bool = False,
) -> tuple[list[str] | None, str | None]:
    """(comando, motivo_skip): esattamente uno dei due e' valorizzato.

    Comandi prudenti (rate limit, profondita' e severita' limitate);
    il timeout e' gestito dal runner. Target non valido o tipo non
    applicabile -> skip con motivo in italiano.
    """
    if isinstance(spec, str):
        found = SPECS_BY_KEY.get(spec)
        if found is None:
            return None, f"strumento sconosciuto: {spec}"
        spec = found
    target = str(target or "").strip()
    target_type = str(target_type or "").strip().lower()
    if target_type not in spec.targets:
        return None, (
            f"{spec.label} non e' applicabile a un target di tipo "
            f"'{target_type or 'sconosciuto'}' (tipi supportati: "
            f"{', '.join(spec.targets)})"
        )

    domain: str | None = None
    url: str | None = None
    if target_type == "domain":
        domain = _valid_domain(target)
        if domain is None:
            return None, f"dominio non valido: '{redact_text(target, 80)}'"
        if _host_is_local(domain) and not allow_private:
            return None, (
                "target locale/privato: consentito solo a strumenti "
                "attivi con autorizzazione esplicita"
            )
        url = f"https://{domain}"
    elif target_type == "url":
        url = _valid_url(target, allow_private=allow_private)
        if url is None:
            return None, (
                f"URL non valido o locale/privato senza autorizzazione "
                f"attiva: '{redact_text(target, 80)}'"
            )
        domain = (urlparse(url).hostname or "").lower()
    elif target_type == "username":
        if not _USERNAME_RE.match(target):
            return None, f"username non valido: '{redact_text(target, 80)}'"
    elif target_type == "repo" and spec.key == "trufflehog":
        if not _GITHUB_REPO_RE.match(target):
            return None, (
                "trufflehog e' supportato solo su URL di repository "
                "GitHub pubblici (https://github.com/owner/repo)"
            )
        url = target.rstrip("/")
    elif target_type in ("file", "repo"):
        if not target or "\n" in target or "\r" in target:
            return None, "percorso locale non valido"
        local = os.path.abspath(os.path.expanduser(target))
        if spec.key == "gitleaks":
            if not os.path.isdir(local):
                return None, (
                    "gitleaks richiede una directory locale esistente: "
                    f"'{redact_text(target, 80)}' non lo e'"
                )
            return [
                spec.binary, "detect", "--source", local, "--no-git",
                "--report-format", "json", "--report-path", "/dev/stdout",
                "--exit-code", "0",
            ], None
        if spec.key == "exiftool":
            if not os.path.isfile(local):
                return None, (
                    "exiftool richiede un file locale esistente: "
                    f"'{redact_text(target, 80)}' non lo e'"
                )
            return [spec.binary, "-json", local], None
        return None, f"{spec.label} non gestisce target locali"

    key = spec.key
    if key == "sherlock":
        return [
            spec.binary, target, "--print-found", "--timeout", "10",
        ], None
    if key == "maigret":
        # maigret 0.6.7 non ha --print-found: non passarlo mai.
        return [spec.binary, target, "--timeout", "10"], None
    if key == "trufflehog":
        # --no-verification: mai verificare dal vivo un segreto trovato.
        return [
            spec.binary, "git", url, "--json", "--no-verification",
        ], None
    if domain is None or url is None:  # tipi gia' validati sopra
        return None, f"target non gestito per {spec.label}"
    if key == "subfinder":
        return [spec.binary, "-d", domain, "-silent"], None
    if key == "httpx":
        return [
            spec.binary, "-u", url, "-silent", "-json",
            "-status-code", "-title", "-tech-detect",
        ], None
    if key == "dnsx":
        return [spec.binary, "-d", domain, "-silent"], None
    if key == "amass":
        return [spec.binary, "enum", "-passive", "-d", domain, "-silent"], None
    if key == "bbot":
        return [spec.binary, "-t", domain, "-f", "passive", "-y"], None
    if key == "wafw00f":
        return [spec.binary, domain if target_type == "domain" else url], None
    if key == "whatweb":
        return [spec.binary, "--log-json=-", url], None
    if key == "theharvester":
        return [spec.binary, "-d", domain, "-b", "crtsh", "-l", "100"], None
    if key == "gowitness":
        return [spec.binary, "single", "--url", url, "--write-json"], None
    if key == "katana":
        return [spec.binary, "-u", url, "-silent", "-d", "1", "-j"], None
    if key == "nuclei":
        return [
            spec.binary, "-u", url, "-silent", "-jsonl",
            "-severity", "medium,high,critical", "-rate-limit", "10",
        ], None
    if key == "nmap":
        return [
            spec.binary, "-Pn", "-T3", "--top-ports", "100",
            "-oX", "-", domain,
        ], None
    if key == "wpscan":
        return [
            spec.binary, "--url", url, "--no-banner", "--format", "json",
        ], None
    if key in ("ffuf", "gobuster"):
        wordlist = next((w for w in _WORDLISTS if os.path.isfile(w)), None)
        if wordlist is None:
            return None, (
                f"{spec.label} saltato: nessuna wordlist nota trovata "
                f"({', '.join(_WORDLISTS)})"
            )
        if key == "ffuf":
            return [
                spec.binary, "-u", url.rstrip("/") + "/FUZZ",
                "-w", wordlist, "-mc", "200,204,301,302,307,401,403",
                "-t", "10", "-rate", "20", "-s",
            ], None
        return [
            spec.binary, "dir", "-u", url, "-w", wordlist,
            "-t", "10", "--delay", "50ms", "--no-error", "-q",
        ], None
    return None, f"nessun comando definito per {spec.label}"


# ---------------------------------------------------------------------------
# Parsing output
# ---------------------------------------------------------------------------

def _entity(kind: str, value: str, confidence: str, source: str) -> dict[str, Any]:
    return {
        "type": kind,
        "value": redact_text(value, 500),
        "confidence": confidence,
        "source": source,
    }


def _finding(
    code: str,
    severity: str,
    confidence: str,
    basis: str,
    params: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "confidence": confidence,
        "kind": "fact",
        "area": "domain",
        "basis": basis,
        "params": {
            str(k): (redact_text(v, 200) if isinstance(v, str) else v)
            for k, v in params.items()
        },
    }


def _dedup_entities(entities: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for entity in entities:
        marker = (str(entity.get("type", "")), str(entity.get("value", "")).lower())
        if not marker[1] or marker in seen:
            continue
        seen.add(marker)
        out.append(entity)
        if len(out) >= _MAX_ENTITIES:
            break
    return out


def _dedup_findings(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for finding in findings:
        marker = str(finding.get("code", "")) + "|" + json.dumps(
            finding.get("params", {}), sort_keys=True, default=str
        )
        if marker in seen:
            continue
        seen.add(marker)
        out.append(finding)
        if len(out) >= _MAX_FINDINGS:
            break
    return out


def _json_objects(stdout: str) -> list[dict[str, Any]]:
    """Oggetti JSON da output JSON, JSONL o array; malformato -> []."""
    text = stdout.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        parsed = None
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    objects: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip().rstrip(",")
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(item, dict):
            objects.append(item)
    return objects


def _lines(stdout: str) -> list[str]:
    return [
        line.strip()
        for line in _ANSI_RE.sub("", stdout).splitlines()
        if line.strip()
    ]


def _nested_file(data: Any) -> str:
    """Cerca un campo 'file' annidato (metadati trufflehog)."""
    if isinstance(data, Mapping):
        for key, value in data.items():
            if str(key).lower() == "file" and isinstance(value, str):
                return value
        for value in data.values():
            found = _nested_file(value)
            if found:
                return found
    elif isinstance(data, list):
        for item in data:
            found = _nested_file(item)
            if found:
                return found
    return ""


def parse_external_output(
    key: str, stdout: str, target: str
) -> dict[str, Any]:
    """Normalizza l'output di un tool: entita', finding, record, sintesi.

    Parsing stretto per formato atteso con fallback riga per riga dove
    il formato e' testuale; output malformato -> ``records: 0`` senza
    crash. I valori dei segreti non vengono mai copiati nell'output.
    """
    spec = SPECS_BY_KEY.get(str(key))
    text = (stdout or "")[:MAX_OUTPUT_BYTES]
    entities: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    records = 0
    summary = ""

    if spec is None:
        return {
            "entities": [], "findings": [], "records": 0,
            "summary": f"strumento sconosciuto: {key}",
        }
    label = spec.label

    if key in ("subfinder", "amass", "dnsx"):
        confidence = "high" if key == "dnsx" else "medium"
        for line in _lines(text):
            candidate = _valid_domain(line.split()[0].strip("[](),"))
            if candidate:
                records += 1
                entities.append(_entity("domain", candidate, confidence, key))
        summary = f"{label}: {records} host/sottodomini riportati."
    elif key == "httpx":
        details: list[str] = []
        for obj in _json_objects(text):
            records += 1
            url = str(obj.get("url") or "")
            host = str(obj.get("host") or obj.get("input") or "")
            host_domain = _valid_domain(host.split(":")[0]) if host else None
            if host_domain:
                entities.append(_entity("domain", host_domain, "high", key))
            if url.startswith(("http://", "https://")):
                entities.append(_entity("url", url, "high", key))
            status = obj.get("status_code") or obj.get("status-code")
            title = redact_text(obj.get("title") or "", 80)
            tech = obj.get("tech") or obj.get("technologies") or []
            tech_text = ", ".join(str(t) for t in tech[:8]) if isinstance(tech, list) else ""
            piece = " ".join(
                p for p in (
                    f"HTTP {status}" if status else "",
                    f"'{title}'" if title else "",
                    f"tech: {tech_text}" if tech_text else "",
                ) if p
            )
            if piece:
                details.append(piece)
        summary = f"{label}: {records} risposte HTTP." + (
            " " + "; ".join(details[:3]) if details else ""
        )
    elif key == "katana":
        for obj in _json_objects(text):
            request = obj.get("request") if isinstance(obj.get("request"), Mapping) else {}
            url = str(
                obj.get("url") or obj.get("endpoint")
                or request.get("endpoint") or ""
            )
            if url.startswith(("http://", "https://")):
                records += 1
                entities.append(_entity("url", url, "medium", key))
        if records == 0:  # fallback: URL per riga
            for line in _lines(text):
                if line.startswith(("http://", "https://")) and " " not in line:
                    records += 1
                    entities.append(_entity("url", line, "medium", key))
        summary = f"{label}: {records} URL scoperti dal crawling."
    elif key == "nuclei":
        severity_codes = {
            "critical": "EXT_VULN_CRITICAL",
            "high": "EXT_VULN_HIGH",
            "medium": "EXT_VULN_MEDIUM",
        }
        for obj in _json_objects(text):
            records += 1
            info = obj.get("info") if isinstance(obj.get("info"), Mapping) else {}
            severity = str(info.get("severity") or "").lower()
            matched = str(obj.get("matched-at") or obj.get("host") or "")
            if matched.startswith(("http://", "https://")):
                entities.append(_entity("url", matched, "medium", key))
            if severity in severity_codes:
                findings.append(_finding(
                    severity_codes[severity], severity, "medium", key,
                    {
                        "tool": key,
                        "template_id": str(obj.get("template-id") or ""),
                        "name": str(info.get("name") or ""),
                        "matched_at": matched,
                    },
                ))
        summary = (
            f"{label}: {records} match da template, "
            f"{len(findings)} di severita' medium o superiore "
            "(da verificare manualmente: possibili falsi positivi)."
        )
    elif key in ("bbot", "theharvester"):
        base = _valid_domain(str(target or "")) or ""
        seen_lines = 0
        for line in _lines(text):
            found_here = False
            for email in _EMAIL_RE.findall(line):
                entities.append(_entity("email", email.lower(), "medium", key))
                found_here = True
            for token in re.split(r"[\s\t,;|]+", line):
                candidate = _valid_domain(token.strip("[]()<>").split(":")[0])
                if candidate and (
                    not base or candidate == base or candidate.endswith("." + base)
                ):
                    entities.append(_entity("domain", candidate, "medium", key))
                    found_here = True
            if found_here:
                seen_lines += 1
        entities = _dedup_entities(entities)
        records = len(entities)
        summary = (
            f"{label}: {records} entita' (host/email) da "
            f"{seen_lines} righe di output."
        )
    elif key == "wafw00f":
        match = re.search(r"is behind (.+?)(?: WAF)?[.\n]", text)
        if match:
            records = 1
            summary = f"{label}: WAF rilevato: {redact_text(match.group(1), 80)}."
        elif "no waf" in text.lower():
            records = 1
            summary = f"{label}: nessun WAF rilevato."
        else:
            summary = f"{label}: output non interpretabile."
    elif key == "whatweb":
        plugins: list[str] = []
        for obj in _json_objects(text):
            records += 1
            target_url = str(obj.get("target") or "")
            if target_url.startswith(("http://", "https://")):
                entities.append(_entity("url", target_url, "medium", key))
            found = obj.get("plugins")
            if isinstance(found, Mapping):
                plugins.extend(str(name) for name in found.keys())
        summary = f"{label}: {records} record." + (
            " Tecnologie: " + ", ".join(sorted(set(plugins))[:15]) + "."
            if plugins else ""
        )
    elif key == "gowitness":
        for obj in _json_objects(text):
            records += 1
            url = str(obj.get("url") or obj.get("final_url") or "")
            if url.startswith(("http://", "https://")):
                entities.append(_entity("url", url, "medium", key))
        summary = (
            f"{label}: {records} record JSON; screenshot non garantito "
            "(dipende dal browser headless disponibile)."
        )
    elif key in ("ffuf", "gobuster"):
        base_url = (
            str(target) if str(target).startswith(("http://", "https://"))
            else f"https://{target}"
        ).rstrip("/")
        for line in _lines(text):
            url_match = _URL_RE.search(line)
            path_match = re.match(r"(/\S*)\s+\(Status:\s*\d+\)", line)
            if url_match:
                records += 1
                entities.append(
                    _entity("url", url_match.group(0).rstrip(".,"), "medium", key)
                )
            elif path_match:
                records += 1
                entities.append(
                    _entity("url", base_url + path_match.group(1), "medium", key)
                )
        summary = f"{label}: {records} percorsi con risposta interessante."
    elif key == "wpscan":
        objects = _json_objects(text)
        vuln_sources: list[tuple[str, Any]] = []
        for obj in objects:
            records += 1
            version = obj.get("version") if isinstance(obj.get("version"), Mapping) else {}
            vuln_sources.append(("wordpress", version.get("vulnerabilities")))
            theme = obj.get("main_theme") if isinstance(obj.get("main_theme"), Mapping) else {}
            vuln_sources.append(("tema", theme.get("vulnerabilities")))
            plugins = obj.get("plugins") if isinstance(obj.get("plugins"), Mapping) else {}
            for name, data in plugins.items():
                if isinstance(data, Mapping):
                    vuln_sources.append((str(name), data.get("vulnerabilities")))
        for component, vulns in vuln_sources:
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, Mapping):
                    continue
                findings.append(_finding(
                    "EXT_WPSCAN_VULN", "high", "medium", key,
                    {
                        "tool": key,
                        "component": component,
                        "title": str(vuln.get("title") or ""),
                    },
                ))
        summary = (
            f"{label}: {records} record JSON, "
            f"{len(findings)} vulnerabilita' WordPress riportate."
        )
    elif key == "nmap":
        open_ports: list[str] = []
        try:
            root = ET.fromstring(text.strip())
        except (ET.ParseError, ValueError):
            root = None
        if root is not None:
            for host in root.iter("host"):
                hostname_el = host.find("./hostnames/hostname")
                if hostname_el is not None:
                    candidate = _valid_domain(hostname_el.get("name", ""))
                    if candidate:
                        entities.append(
                            _entity("domain", candidate, "high", key)
                        )
                for port_el in host.findall("./ports/port"):
                    state_el = port_el.find("state")
                    if state_el is None or state_el.get("state") != "open":
                        continue
                    try:
                        port = int(port_el.get("portid", "0"))
                    except ValueError:
                        continue
                    service_el = port_el.find("service")
                    service = (
                        service_el.get("name", "") if service_el is not None else ""
                    )
                    records += 1
                    open_ports.append(f"{port}/{port_el.get('protocol', 'tcp')}")
                    if port in RISKY_PORTS:
                        findings.append(_finding(
                            "EXT_OPEN_RISKY_PORT", "medium", "high", key,
                            {
                                "tool": key,
                                "port": port,
                                "protocol": port_el.get("protocol", "tcp"),
                                "service": service,
                                "host": str(target or ""),
                            },
                        ))
        summary = f"{label}: {records} porte aperte" + (
            f" ({', '.join(open_ports[:20])})." if open_ports else "."
        )
    elif key in ("sherlock", "maigret"):
        for line in _lines(text):
            if "[+]" not in line:
                continue
            url_match = _URL_RE.search(line)
            if not url_match:
                continue
            url = url_match.group(0).rstrip(".,)")
            records += 1
            entities.append(_entity("url", url, "medium", key))
            handle = urlparse(url).path.rstrip("/").rsplit("/", 1)[-1].lstrip("@")
            if _USERNAME_RE.match(handle) and handle.lower() not in (
                "user", "users", "profile", "profiles", "channel", "in",
            ):
                entities.append(_entity("username", handle, "medium", key))
        summary = (
            f"{label}: {records} profili pubblici trovati per lo "
            "username (omonimia possibile: verificare manualmente)."
        )
    elif key == "trufflehog":
        for obj in _json_objects(text):
            records += 1
            # Solo detector e file: Raw/RawV2/Redacted mai copiati.
            findings.append(_finding(
                "EXT_SECRET_FOUND", "high", "medium", key,
                {
                    "tool": key,
                    "detector": str(
                        obj.get("DetectorName") or obj.get("DetectorType") or ""
                    ),
                    "file": _nested_file(obj.get("SourceMetadata")),
                    "verified": bool(obj.get("Verified")),
                },
            ))
        summary = (
            f"{label}: {records} segreti potenziali trovati "
            "(valori mai riportati, nessuna verifica live)."
        )
    elif key == "gitleaks":
        for obj in _json_objects(text):
            records += 1
            # Solo regola e file: Secret/Match mai copiati.
            findings.append(_finding(
                "EXT_SECRET_FOUND", "high", "medium", key,
                {
                    "tool": key,
                    "detector": str(obj.get("RuleID") or ""),
                    "file": str(obj.get("File") or ""),
                    "line": obj.get("StartLine") if isinstance(
                        obj.get("StartLine"), int
                    ) else "",
                },
            ))
        summary = (
            f"{label}: {records} segreti potenziali trovati "
            "(valori mai riportati)."
        )
    elif key == "exiftool":
        file_types: list[str] = []
        field_count = 0
        for obj in _json_objects(text):
            records += 1
            field_count += len(obj)
            if obj.get("FileType"):
                file_types.append(str(obj["FileType"]))
            for value in obj.values():
                if isinstance(value, str):
                    for email in _EMAIL_RE.findall(value):
                        entities.append(
                            _entity("email", email.lower(), "medium", key)
                        )
        summary = (
            f"{label}: {records} record EXIF, {field_count} campi"
            + (f", tipo {', '.join(file_types[:3])}" if file_types else "")
            + " (metadati completi non riportati per prudenza)."
        )
    else:  # pragma: no cover - tutti gli spec hanno un ramo sopra
        summary = f"{label}: nessun parser per questo strumento."

    return {
        "entities": _dedup_entities(entities),
        "findings": _dedup_findings(findings),
        "records": records,
        "summary": redact_text(summary, 600),
    }


# ---------------------------------------------------------------------------
# Esecuzione
# ---------------------------------------------------------------------------

def run_external_tools(
    target: str,
    target_type: str,
    tools: Iterable[str] | str,
    authorized_active: bool = False,
    timeout: float = 120.0,
    path_env: str | None = None,
) -> dict[str, Any]:
    """Esegue gli strumenti richiesti e restituisce la sezione risultati.

    ``timeout`` e' per singolo strumento. Gli attivi senza
    ``authorized_active`` risultano ``saltato_attivo`` e il binario non
    viene invocato in alcun modo. Mai eccezioni verso il chiamante.
    """
    if not math.isfinite(timeout) or timeout <= 0:
        timeout = 120.0
    timeout = min(float(timeout), MAX_TOOL_TIMEOUT_SECONDS)
    if isinstance(tools, str):
        requested = [tools]
    else:
        requested = [str(tool) for tool in (tools or [])]
    section: dict[str, Any] = {
        "requested": requested,
        "authorized_active": bool(authorized_active),
        "tools": [],
        "entities": [],
        "findings": [],
    }
    all_entities: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []

    seen_keys: set[str] = set()
    for key in requested:
        if key in seen_keys:
            continue
        seen_keys.add(key)
        entry = _run_one(
            key, target, target_type,
            authorized_active=bool(authorized_active),
            timeout=timeout,
            path_env=path_env,
        )
        section["tools"].append(entry)
        all_entities.extend(entry["entities"])
        all_findings.extend(entry["findings"])

    section["entities"] = _dedup_entities(all_entities)
    section["findings"] = _dedup_findings(all_findings)
    return section


def _run_one(
    key: str,
    target: str,
    target_type: str,
    *,
    authorized_active: bool,
    timeout: float,
    path_env: str | None,
) -> dict[str, Any]:
    spec = SPECS_BY_KEY.get(key)
    entry: dict[str, Any] = {
        "tool": key,
        "label": spec.label if spec else key,
        "category": spec.category if spec else "",
        "status": "errore",
        "path": None,
        "version": None,
        "command_redacted": "",
        "entities": [],
        "findings": [],
        "records": 0,
        "summary": "",
        "note": "",
    }
    if spec is None:
        entry["summary"] = f"strumento sconosciuto: '{key}'"
        entry["note"] = (
            "Chiavi valide: " + ", ".join(s.key for s in EXTERNAL_TOOL_SPECS)
        )
        return entry

    if spec.category == "attivo" and not authorized_active:
        # Gate legale: nessuna invocazione, neppure il probe versione.
        entry["status"] = "saltato_attivo"
        entry["path"] = _which(spec, path_env)
        entry["summary"] = (
            f"{spec.label}: strumento attivo saltato, autorizzazione "
            "non dichiarata."
        )
        entry["note"] = ACTIVE_WARNING
        return entry

    command, skip_reason = build_command(
        spec, target, target_type,
        allow_private=bool(authorized_active and spec.category == "attivo"),
    )
    if command is None:
        entry["status"] = "non_applicabile"
        entry["path"] = _which(spec, path_env)
        entry["summary"] = skip_reason or "non applicabile a questo target"
        entry["note"] = entry["summary"]
        return entry
    entry["command_redacted"] = redact_text(" ".join(command), 600)

    started = time.monotonic()
    detected = _detect_one(
        spec, path_env, version_timeout=min(5.0, max(0.05, timeout))
    )
    entry["path"] = detected["path"]
    entry["version"] = detected["version"]
    if not detected["present"]:
        entry["status"] = "assente"
        entry["summary"] = f"{spec.label}: strumento assente, non eseguito."
        note_parts = [p for p in (detected["note"],) if p]
        note_parts.append(f"Installazione: {spec.install_hint}")
        entry["note"] = "; ".join(note_parts)
        return entry

    argv = [detected["path"]] + command[1:]
    # Il timeout copre probe versione + esecuzione, non solo l'ultima.
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        entry["status"] = "timeout"
        entry["summary"] = (
            f"{spec.label}: timeout dopo {timeout:g} s gia' nel probe "
            "di versione, strumento non eseguito."
        )
        return entry
    outcome = _run_bounded(argv, timeout=remaining, path_env=path_env)
    parsed = parse_external_output(key, outcome["stdout"], target)
    entry["entities"] = parsed["entities"]
    entry["findings"] = parsed["findings"]
    entry["records"] = parsed["records"]
    entry["summary"] = parsed["summary"]
    notes: list[str] = []
    if key == "gowitness":
        notes.append(
            "screenshot non garantito: richiede un browser headless "
            "funzionante"
        )
    if outcome["truncated"]:
        notes.append("output troncato a 2 MB")

    if outcome["timed_out"]:
        entry["status"] = "timeout"
        entry["summary"] = (
            f"{spec.label}: timeout dopo {timeout:g} s, processo "
            f"ucciso. Record parziali: {parsed['records']}."
        )
        notes.append("aumenta il timeout o riduci l'ambito dello scan")
    elif outcome["error"]:
        entry["status"] = "errore"
        entry["summary"] = (
            f"{spec.label}: impossibile eseguire lo strumento "
            f"({redact_text(outcome['error'], 160)})."
        )
    elif outcome["returncode"] not in (0, None) and parsed["records"] == 0:
        entry["status"] = "errore"
        stderr_line = _version_line(outcome["stderr"]) or ""
        entry["summary"] = (
            f"{spec.label}: codice di uscita {outcome['returncode']}, "
            "nessun record interpretabile."
            + (f" Dettaglio: {stderr_line}" if stderr_line else "")
        )
    else:
        entry["status"] = "ok"
        if outcome["returncode"] not in (0, None):
            notes.append(
                f"codice di uscita {outcome['returncode']} con record "
                "interpretabili"
            )
    entry["note"] = "; ".join(notes)
    return entry


__all__ = [
    "ACTIVE_TOOLS",
    "ACTIVE_WARNING",
    "EXTERNAL_TOOL_SPECS",
    "PASSIVE_PRESET_TOOLS",
    "SPECS_BY_KEY",
    "ToolSpec",
    "build_command",
    "detect_external_tools",
    "parse_external_output",
    "redact_text",
    "run_external_tools",
]
