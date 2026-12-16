"""Controllo pre-scansione (``osintr --doctor``).

Verifica l'ambiente prima di una scansione — versione Python e
dipendenze, chiavi configurate, raggiungibilita' di rete dei provider,
modelli AI disponibili e spazio disco nella cartella dei report — e
segnala in italiano chiaro cosa manca e come rimediare.

Logica pura e testabile: :func:`run_doctor_checks` non stampa nulla e
non tocca la rete se le si inietta una ``probe`` finta; la stampa e'
tutta in :func:`print_doctor_report`. I valori delle chiavi non
compaiono mai nei risultati: si elencano solo i *nomi* delle chiavi
mancanti. La CLI (``osintr --doctor``) cablera' queste due funzioni.

Il controllo degli strumenti esterni (``whois``, ``phonenumbers``,
``holehe``, ``socialscan``) e' iniettabili per i test tramite il
parametro ``tools_available`` di :func:`run_doctor_checks`; con i
default rileva l'ambiente reale (binario nel PATH, modulo importabile
o eseguibile accanto all'interprete Python in uso, cosi' funziona
anche quando ``.venv/bin`` non e' nel PATH).
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Mapping, TextIO

from .app import Runtime
from .config import ACTIVE_CONFIG_KEYS, DISABLED_BY_CHOICE
from .sources.ai_chain import CHAIN_ORDER, PROVIDER_LABELS
from .sources.gemini import FALLBACK_MODELS as GEMINI_MODELS
from .sources.openai_chat import (
    GROQ_FALLBACK_MODELS,
    OPENROUTER_FALLBACK_MODELS,
)

__all__ = [
    "Check",
    "NETWORK_HOSTS",
    "AI_KEY_ENV",
    "DEFAULT_MODELS",
    "EXTERNAL_TOOLS",
    "MIN_PYTHON",
    "MIN_DISK_BYTES",
    "LOW_DISK_BYTES",
    "run_doctor_checks",
    "print_doctor_report",
    "default_probe",
    "tool_available",
]

# Versione minima di Python supportata dallo strumento.
MIN_PYTHON = (3, 10)

# Spazio disco: sotto 100 MB la scansione non puo' partire (ERRORE),
# sotto 1 GB e' a rischio (AVVISO).
MIN_DISK_BYTES = 100 * 1024 * 1024
LOW_DISK_BYTES = 1024 * 1024 * 1024

# Host dei provider principali + un servizio senza chiave (per
# distinguere "rete assente" da "un provider non risponde").
NETWORK_HOSTS: tuple[str, ...] = (
    "generativelanguage.googleapis.com",  # Gemini
    "api.groq.com",  # Groq
    "openrouter.ai",  # OpenRouter
    "brasilapi.com.br",  # servizio senza chiave
    "minhareceita.org",  # fallback CNPJ senza chiave
    "api.casadosdados.com.br",  # ricerca nome->CNPJ senza chiave
    "crt.sh",  # servizio senza chiave
    "api.virustotal.com",  # VirusTotal
    "otx.alienvault.com",  # AlienVault OTX
    "urlscan.io",  # urlscan.io
    "api.greynoise.io",  # GreyNoise
    "urlhaus-api.abuse.ch",  # abuse.ch URLhaus
    "api.securitytrails.com",  # SecurityTrails
    "api.etherscan.io",  # Etherscan / BscScan (API V2 unificata)
    "apilist.tronscanapi.com",  # Tronscan
    "graph.mapillary.com",  # Mapillary
    "catalogue.dataspace.copernicus.eu",  # Copernicus Data Space
    "overpass-api.de",  # Overpass / OpenStreetMap
    "mempool.space",  # Bitcoin (senza chiave)
    "api.gleif.org",  # GLEIF LEI (senza chiave)
    "api.hunter.io",  # Hunter.io
    "opensky-network.org",  # OpenSky voli (senza chiave)
    "ais.openwaters.io",  # AIS navi (senza chiave)
    "opencellid.org",  # OpenCelliD celle
    "www.cisa.gov",  # CISA KEV (senza chiave)
    "www.sec.gov",  # SEC EDGAR (senza chiave)
    "www.esma.europa.eu",  # Registri ESMA/CONSOB (senza chiave)
    "www.einforma.pt",  # Registro societario PT (senza chiave)
)

# Chiave di configurazione per ogni provider AI della catena.
AI_KEY_ENV = {
    "gemini": "GOOGLE_API_KEY",
    "groq": "GROQ_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}

# Modelli di default per provider (quelli usati se l'utente non li
# sovrascrive con GEMINI_MODELS / GROQ_MODELS / OPENROUTER_MODELS).
DEFAULT_MODELS = {
    "gemini": GEMINI_MODELS,
    "groq": GROQ_FALLBACK_MODELS,
    "openrouter": OPENROUTER_FALLBACK_MODELS,
}


@dataclass
class Check:
    """Un singolo controllo pre-scansione."""

    nome: str
    esito: str  # "OK" | "AVVISO" | "ERRORE"
    dettaglio: str  # italiano chiaro, mai con valori di chiavi
    rimedio: str = ""  # italiano chiaro, "" se non serve


def default_probe(host: str, timeout: float = 3.0) -> bool:
    """Raggiungibilita' di un host (connessione TCP alla porta 443).

    Solo un test di connettivita': non invia credenziali e non fa
    richieste HTTP. ``False`` per qualsiasi errore di rete.
    """

    try:
        with socket.create_connection((host, 443), timeout=timeout):
            return True
    except OSError:
        return False


def _human_bytes(size: int) -> str:
    if size >= 1024 * 1024 * 1024:
        return f"{size / (1024 ** 3):.1f} GB"
    if size >= 1024 * 1024:
        return f"{size / (1024 ** 2):.0f} MB"
    return f"{size // 1024} KB"


# Strumenti esterni usati dalle scansioni. Ogni voce: (chiave, cosa
# serve / cosa si perde se manca, come installarlo). ``whois`` e' un
# binario di sistema; ``phonenumbers`` una libreria Python;
# ``holehe`` e ``socialscan`` sono comandi installati con pip nel venv
# (gli scanner li lanciano come comandi, non come librerie).
EXTERNAL_TOOLS: tuple[tuple[str, str, str], ...] = (
    (
        "whois",
        "binario di sistema `whois` (ricerca WHOIS dei domini: "
        "proprietario e data di registrazione)",
        "Debian/Ubuntu: sudo apt update && sudo apt install whois "
        "(se apt si blocca dietro proxy, scarica il .deb da "
        "archive.ubuntu.com/pool/main/w/whois/ e installalo con "
        "sudo dpkg -i); macOS: brew install whois; "
        "iSH/Alpine: apk add whois",
    ),
    (
        "phonenumbers",
        "libreria Python `phonenumbers` (validazione dei numeri di "
        "telefono: validita', paese, operatore, tipo di linea)",
        "Nel venv del progetto: .venv/bin/pip install phonenumbers",
    ),
    (
        "holehe",
        "comando `holehe` (verifica se un'email e' registrata su "
        "decine di servizi online)",
        "Nel venv del progetto: .venv/bin/pip install holehe",
    ),
    (
        "socialscan",
        "comando `socialscan` (verifica se un'email o uno username e' "
        "registrato su GitHub, Twitter, Instagram e altri social)",
        "Nel venv del progetto: .venv/bin/pip install socialscan",
    ),
    (
        "maigret",
        "comando `maigret` (ricerca uno username su migliaia di siti, "
        "con punteggio di affidabilita' e scoperta di alias)",
        "Nel venv del progetto: .venv/bin/pip install maigret",
    ),
    (
        "sherlock",
        "comando `sherlock` (ricerca uno username su circa 400 siti)",
        "Nel venv del progetto: .venv/bin/pip install sherlock-project",
    ),
    (
        "theHarvester",
        "comando `theHarvester` (email e host di un dominio da fonti pubbliche)",
        "Riesegui sh install.sh: installa theHarvester 4.10.1 da GitHub con fallback Playwright compatibile su Alpine/Python 3.14 (serve git; pip install theHarvester NON funziona)",
    ),
)


def tool_available(key: str) -> bool:
    """True se lo strumento esterno ``key`` e' utilizzabile.

    ``whois``: basta il binario nel PATH. ``phonenumbers``: basta il
    modulo importabile. ``holehe``/``socialscan``/``maigret``/
    ``sherlock``/``theHarvester``: basta il modulo importabile, il
    comando nel PATH, oppure l'eseguibile accanto all'interprete Python
    in uso (il venv puo' non essere nel PATH quando ``osintr`` gira dal
    comando installato). Nota: dalla versione 0.16.2 il modulo
    importabile di sherlock-project e' ``sherlock_project`` (il comando
    resta ``sherlock``).
    """

    if key == "whois":
        return shutil.which("whois") is not None
    if key in ("holehe", "socialscan", "maigret", "sherlock", "theHarvester"):
        module = {"sherlock": "sherlock_project"}.get(key, key)
        try:
            if importlib.util.find_spec(module) is not None:
                return True
        except (ImportError, ValueError):
            pass
        if shutil.which(key) is not None:
            return True
        candidate = os.path.join(os.path.dirname(sys.executable), key)
        return os.path.isfile(candidate) and os.access(candidate, os.X_OK)
    try:
        return importlib.util.find_spec(key) is not None
    except (ImportError, ValueError):
        return False


def _check_external_tools(
    tools_available: Mapping[str, bool] | None = None,
) -> Check:
    missing: list[tuple[str, str, str]] = []
    for key, descrizione, rimedio in EXTERNAL_TOOLS:
        if tools_available is not None and key in tools_available:
            ok = tools_available[key]
        else:
            ok = tool_available(key)
        if not ok:
            missing.append((key, descrizione, rimedio))
    if not missing:
        return Check(
            nome="Strumenti esterni (whois, telefono, email)",
            esito="OK",
            dettaglio=(
                "whois, phonenumbers, holehe, socialscan, maigret, "
                "sherlock e theHarvester presenti: WHOIS dei domini, "
                "validazione dei telefoni, controlli email e ricerca "
                "username attivi."
            ),
        )
    if len(missing) == 1:
        key, descrizione, rimedio = missing[0]
        return Check(
            nome="Strumenti esterni (whois, telefono, email)",
            esito="AVVISO",
            dettaglio=(
                f"Manca {descrizione}. Le scansioni continuano ma "
                "quella funzione sara' disattivata."
            ),
            rimedio=f"Installa {key} con: {rimedio}",
        )
    elenco = "; ".join(f"{key}: {descrizione}" for key, descrizione, _ in missing)
    rimedi = "; ".join(f"{key}: {rimedio}" for key, _, rimedio in missing)
    return Check(
        nome="Strumenti esterni (whois, telefono, email)",
        esito="AVVISO",
        dettaglio=(
            f"Mancano {len(missing)} strumenti esterni ({elenco}). "
            "Le scansioni continuano ma quelle funzioni saranno disattivate."
        ),
        rimedio=f"Per installarli: {rimedi}",
    )


def _check_python(
    python_version: tuple[int, int] | None,
    reportlab_available: bool | None,
) -> Check:
    version = python_version if python_version is not None else sys.version_info[:2]
    version_text = f"Python {version[0]}.{version[1]}"
    has_reportlab = (
        reportlab_available
        if reportlab_available is not None
        else importlib.util.find_spec("reportlab") is not None
    )
    if version < MIN_PYTHON:
        return Check(
            nome="Python e dipendenze",
            esito="ERRORE",
            dettaglio=(
                f"{version_text}: serve Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} "
                "o superiore per far girare OSINTR."
                + (
                    " Inoltre reportlab non e' installato: i PDF non saranno disponibili."
                    if not has_reportlab
                    else ""
                )
            ),
            rimedio=(
                "Aggiorna Python ad almeno la versione "
                f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
                + (
                    " e poi installa reportlab con: pip install reportlab"
                    if not has_reportlab
                    else ""
                )
                + "."
            ),
        )
    if not has_reportlab:
        return Check(
            nome="Python e dipendenze",
            esito="AVVISO",
            dettaglio=(
                f"{version_text}: OK. reportlab non e' installato: "
                "i PDF non saranno disponibili (i report JSON funzionano comunque)."
            ),
            rimedio="Installa reportlab con: pip install reportlab",
        )
    return Check(
        nome="Python e dipendenze",
        esito="OK",
        dettaglio=f"{version_text}: OK. reportlab installato: i PDF saranno disponibili.",
    )


def _check_keys(runtime: Runtime) -> Check:
    configured = [
        name for name, _desc, _url in ACTIVE_CONFIG_KEYS if runtime.api_key(name)
    ]
    missing = [
        name for name, _desc, _url in ACTIVE_CONFIG_KEYS if not runtime.api_key(name)
    ]
    total = len(ACTIVE_CONFIG_KEYS)
    ai_missing = [name for name in AI_KEY_ENV.values() if name in missing]
    disabled_note = (
        "Instagram: disabilitato per scelta dell'utente (modulo spento, "
        "non è una chiave mancante)."
        if DISABLED_BY_CHOICE
        else ""
    )
    if not missing:
        return Check(
            nome="Chiavi API configurate",
            esito="OK",
            dettaglio=(
                f"Tutte le {total} chiavi sono impostate."
                + (f" {disabled_note}" if disabled_note else "")
            ),
        )
    parts = [f"{len(configured)}/{total} chiavi impostate."]
    if missing:
        parts.append("Mancano: " + ", ".join(missing) + ".")
    if len(ai_missing) == len(AI_KEY_ENV):
        parts.append(
            "Nessuna chiave AI impostata: la sintesi AI sara' saltata "
            "e i report conterranno solo i dati raccolti."
        )
    elif ai_missing:
        parts.append(
            "Alcuni provider AI sono disabilitati "
            f"(senza chiave: {', '.join(ai_missing)}): "
            "la catena usera' solo i provider configurati."
        )
    else:
        parts.append(
            "I provider senza chiave risultano disabilitati: "
            "le sorgenti che ne hanno bisogno verranno saltate."
        )
    if disabled_note:
        parts.append(disabled_note)
    return Check(
        nome="Chiavi API configurate",
        esito="AVVISO",
        dettaglio=" ".join(parts),
        rimedio="Imposta le chiavi mancanti con: osintr --setup",
    )


def _check_network(probe: Callable[[str], bool] | None) -> Check:
    probe_fn = probe if probe is not None else default_probe
    # Parallelo limitato: sequenziale, 28 host x 3s = silenzio fino a 84s
    # su iPhone. Ordine risultati preservato.
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="doctor") as pool:
        outcomes = list(pool.map(lambda h: bool(probe_fn(h)), NETWORK_HOSTS))
    reachable = [h for h, ok in zip(NETWORK_HOSTS, outcomes) if ok]
    unreachable = [h for h, ok in zip(NETWORK_HOSTS, outcomes) if not ok]
    if not reachable:
        return Check(
            nome="Rete e provider",
            esito="ERRORE",
            dettaglio=(
                "Nessun provider raggiungibile "
                f"({', '.join(NETWORK_HOSTS)}): la rete sembra assente, "
                "le scansioni che usano servizi online falliranno."
            ),
            rimedio=(
                "Verifica la connessione a Internet e, se usi un proxy, "
                "controlla che sia configurato correttamente, poi riprova."
            ),
        )
    if unreachable:
        return Check(
            nome="Rete e provider",
            esito="AVVISO",
            dettaglio=(
                f"Raggiungibili {len(reachable)}/{len(NETWORK_HOSTS)} provider. "
                "Non rispondono: " + ", ".join(unreachable) + ". "
                "Le sorgenti di quei provider verranno saltate o falliranno."
            ),
            rimedio=(
                "Riprova piu' tardi: potrebbe essere un problema temporaneo "
                "del provider. Se il problema persiste, verifica il proxy "
                "o la connessione."
            ),
        )
    return Check(
        nome="Rete e provider",
        esito="OK",
        dettaglio=(
            f"Tutti i {len(NETWORK_HOSTS)} provider principali sono raggiungibili."
        ),
    )


def _check_ai_models(runtime: Runtime) -> Check:
    try:
        chain = runtime.ai_sources()
    except Exception:
        chain = None
    if chain is None or not hasattr(chain, "providers"):
        return Check(
            nome="Modelli AI",
            esito="AVVISO",
            dettaglio="Catena AI non disponibile in questo ambiente: sintesi AI saltata, scansioni deterministiche attive.",
            rimedio="Controlla chiavi AI con: osintr --setup",
        )
    sources = dict(chain.providers)
    configured: list[str] = []
    without_models: list[str] = []
    details: list[str] = []
    for name in CHAIN_ORDER:
        label = PROVIDER_LABELS.get(name, name)
        if not runtime.api_key(AI_KEY_ENV[name]):
            continue
        configured.append(name)
        source = sources.get(name)
        models = tuple(getattr(source, "models", ()) or ()) if source else ()
        if not models:
            without_models.append(label)
            details.append(f"{label}: nessun modello noto.")
        else:
            details.append(f"{label}: " + ", ".join(models) + ".")
    if not configured:
        return Check(
            nome="Modelli AI",
            esito="AVVISO",
            dettaglio=(
                "Nessuna chiave AI configurata (Gemini, Groq o OpenRouter): "
                "sintesi AI disabilitata, i report conterranno solo i dati raccolti."
            ),
            rimedio="Imposta almeno una chiave AI con: osintr --setup",
        )
    if without_models:
        return Check(
            nome="Modelli AI",
            esito="AVVISO",
            dettaglio=" ".join(details),
            rimedio=(
                "Controlla la configurazione dei modelli per "
                + ", ".join(without_models)
                + " (variabili GEMINI_MODELS, GROQ_MODELS, OPENROUTER_MODELS)."
            ),
        )
    return Check(
        nome="Modelli AI",
        esito="OK",
        dettaglio=(
            f"{len(configured)} provider AI configurati. " + " ".join(details)
        ),
    )


def _output_problem(output_dir: str) -> str:
    path = os.path.abspath(output_dir)
    if os.path.exists(path) and not os.path.isdir(path):
        return f"La cartella dei report ({output_dir}) esiste ma non e' una cartella: i report non potranno essere salvati."
    ancestor = path
    while not os.path.exists(ancestor):
        parent = os.path.dirname(ancestor)
        if parent == ancestor:
            break
        ancestor = parent
    if not os.path.isdir(ancestor) or not os.access(ancestor, os.W_OK | os.X_OK):
        return f"La cartella dei report ({output_dir}) non e' creabile/scrivibile da qui."
    return ""


def _check_disk(output_dir: str, disk_free_bytes: int | None) -> Check:
    if disk_free_bytes is not None:
        free = disk_free_bytes
    else:
        path = os.path.abspath(output_dir)
        while not os.path.exists(path):
            parent = os.path.dirname(path)
            if parent == path:
                break
            path = parent
        free = shutil.disk_usage(path).free
    problem = _output_problem(output_dir)
    if problem:
        return Check(
            nome="Spazio disco",
            esito="ERRORE",
            dettaglio=problem,
            rimedio="Scegli una cartella scrivibile con --output, oppure correggi permessi/percorso.",
        )
    if free < MIN_DISK_BYTES:
        return Check(
            nome="Spazio disco",
            esito="ERRORE",
            dettaglio=(
                f"Spazio libero nella cartella dei report ({output_dir}): "
                f"{_human_bytes(free)}. Meno di {_human_bytes(MIN_DISK_BYTES)}: "
                "i report potrebbero non essere salvati."
            ),
            rimedio=(
                "Libera spazio su disco oppure usa un'altra cartella "
                "per i report con --output."
            ),
        )
    if free < LOW_DISK_BYTES:
        return Check(
            nome="Spazio disco",
            esito="AVVISO",
            dettaglio=(
                f"Spazio libero nella cartella dei report ({output_dir}): "
                f"{_human_bytes(free)}. Meno di {_human_bytes(LOW_DISK_BYTES)}: "
                "potrebbe non bastare per scansioni con molti report."
            ),
            rimedio=(
                "Libera spazio su disco oppure usa un'altra cartella "
                "per i report con --output."
            ),
        )
    return Check(
        nome="Spazio disco",
        esito="OK",
        dettaglio=(
            f"Spazio libero nella cartella dei report ({output_dir}): "
            f"{_human_bytes(free)}."
        ),
    )


def _check_optional_libraries(
    libraries_available: Mapping[str, bool] | None = None,
) -> Check:
    """Librerie opzionali: presenti = precisione in piu', assenti = fallback."""

    from .optional_libs import library_status

    status = library_status(libraries_available)
    present = [lib for lib in status if lib["present"]]
    missing = [lib for lib in status if not lib["present"]]
    present_text = (
        "; ".join(f"{lib['key']} ({lib['enables']})" for lib in present)
        or "nessuna"
    )
    if not missing:
        return Check(
            nome="Librerie opzionali",
            esito="OK",
            dettaglio=f"Tutte presenti: {present_text}.",
        )
    missing_text = "; ".join(
        f"{lib['key']} manca ({lib['enables']}; {lib['ish']})" for lib in missing
    )
    return Check(
        nome="Librerie opzionali",
        esito="AVVISO",
        dettaglio=(
            f"Presenti: {present_text}. {missing_text}. "
            "Senza, osintr usa i fallback stdlib: funziona tutto, "
            "con meno precisione dove indicato."
        ),
        rimedio=(
            "Installale con: sh install.sh (gruppo opzionale) oppure "
            "pip install dnspython tldextract phonenumbers beautifulsoup4 'soupsieve>=2.6,<3' 'python-dateutil>=2.8.1,<4' "
            "rapidfuzz networkx"
        ),
    )


def _check_cache(runtime: Runtime) -> Check:
    """Cache HTTP locale: percorso, voci, modalita' (mai contenuti)."""

    from .sources.cache import CachedHttpClient, default_cache_path

    path = default_cache_path()
    stats = runtime.cache_stats() if hasattr(runtime, "cache_stats") else None
    if (
        isinstance(getattr(runtime, "http", None), CachedHttpClient)
        and isinstance(stats, Mapping)
        and {"voci_in_cache", "modalita", "hit", "miss"} <= set(stats)
    ):
        return Check(
            nome="Cache locale",
            esito="OK",
            dettaglio=(
                f"Cache SQLite attiva ({path}): {stats['voci_in_cache']} voci, "
                f"modalita' {stats['modalita']}, hit {stats['hit']}, "
                f"miss {stats['miss']}. Solo GET idempotenti, mai segreti; "
                "--no-cache la spegne, --refresh la riscrive."
            ),
        )
    return Check(
        nome="Cache locale",
        esito="OK",
        dettaglio=(
            f"Cache SQLite pronta in {path} (si attiva nelle scansioni; "
            "--no-cache la spegne, --refresh forza risposte fresche)."
        ),
    )


def _check_orchestration_tools() -> Check:
    """Tool esterni opt-in PC/VM (--external-tools/--external-preset).

    Solo rilevamento: osintr non li installa e non li esegue senza
    flag esplicito; gli attivi richiedono --authorized-active.
    """

    try:
        from .sources.external_tools import detect_external_tools

        detected = detect_external_tools()
    except Exception as exc:
        return Check(
            nome="Tool esterni orchestrazione (opt-in)",
            esito="AVVISO",
            dettaglio=(
                "Rilevamento tool esterni non riuscito "
                f"({type(exc).__name__}): le scansioni continuano senza."
            ),
        )
    present = [tool for tool in detected if tool.get("present")]
    absent = [tool for tool in detected if not tool.get("present")]
    if present:
        present_text = "; ".join(
            f"{tool['key']} {tool.get('version') or 'versione n/d'} "
            f"({tool.get('path')}, {tool.get('category')})"
            for tool in present
        )
        dettaglio = (
            f"Presenti {len(present)}/{len(detected)}: {present_text}. "
            "Si eseguono solo con --external-tools/--external-preset; "
            "gli attivi solo con --authorized-active su target "
            "propri/autorizzati."
        )
        if absent:
            dettaglio += (
                " Assenti: " + ", ".join(tool["key"] for tool in absent) + "."
            )
        return Check(
            nome="Tool esterni orchestrazione (opt-in)",
            esito="OK",
            dettaglio=dettaglio,
        )
    return Check(
        nome="Tool esterni orchestrazione (opt-in)",
        esito="AVVISO",
        dettaglio=(
            f"Nessuno dei {len(detected)} tool esterni di orchestrazione "
            "e' presente (normale su iPhone/iSH): --external-tools e "
            "--external-preset salteranno i tool assenti con nota, "
            "le scansioni interne continuano complete. "
            "Assenti: " + ", ".join(tool["key"] for tool in absent) + "."
        ),
        rimedio=(
            "Su PC/VM installa quelli che ti servono (es. ProjectDiscovery "
            "subfinder/httpx/dnsx/nuclei, amass, nmap) dai loro canali "
            "ufficiali; osintr non installa binari pesanti da solo."
        ),
    )


def run_doctor_checks(
    runtime: Runtime,
    *,
    probe: Callable[[str], bool] | None = None,
    output_dir: str = "./osint_reports",
    python_version: tuple[int, int] | None = None,
    reportlab_available: bool | None = None,
    disk_free_bytes: int | None = None,
    tools_available: Mapping[str, bool] | None = None,
    libraries_available: Mapping[str, bool] | None = None,
) -> list[Check]:
    """Esegue i controlli pre-scansione e restituisce la lista dei risultati.

    Non stampa nulla e non usa mai valori di chiavi: i dettagli elencano
    solo i *nomi* delle chiavi mancanti. I parametri opzionali
    (``probe``, ``python_version``, ``reportlab_available``,
    ``disk_free_bytes``, ``tools_available``) esistono per i test e per
    iniettare una probe di rete finta; con i default il controllo usa
    l'ambiente reale.
    """

    return [
        _check_python(python_version, reportlab_available),
        _check_keys(runtime),
        _check_network(probe),
        _check_ai_models(runtime),
        _check_disk(output_dir, disk_free_bytes),
        _check_external_tools(tools_available),
        _check_orchestration_tools(),
        _check_optional_libraries(libraries_available),
        _check_cache(runtime),
    ]


def print_doctor_report(checks: list[Check], out: TextIO | None = None) -> int:
    """Stampa il rapporto del controllo in italiano chiaro.

    Restituisce 0 se nessun controllo e' in ERRORE, 1 altrimenti.
    """

    stream = out if out is not None else sys.stdout
    marks = {"OK": "[OK]", "AVVISO": "[!]", "ERRORE": "[X]"}

    def say(text: str = "") -> None:
        print(text, file=stream)

    say("=" * 60)
    say("CONTROLLO PRE-SCANSIONE OSINTR")
    say("=" * 60)
    counts = {"OK": 0, "AVVISO": 0, "ERRORE": 0}
    for check in checks:
        counts[check.esito] = counts.get(check.esito, 0) + 1
        say(f"\n{marks.get(check.esito, '[?]')} {check.nome}: {check.esito}")
        say(f"    {check.dettaglio}")
        if check.rimedio:
            say(f"    Rimedio: {check.rimedio}")
    say("")
    say("-" * 60)
    say(
        "Riepilogo: "
        f"{counts['OK']} OK, {counts['AVVISO']} avvisi, {counts['ERRORE']} errori."
    )
    if counts["ERRORE"]:
        say(
            "Controllo fallito: risolvi gli errori prima di lanciare la scansione."
        )
        return 1
    if counts["AVVISO"]:
        say(
            "Puoi procedere, ma leggi gli avvisi: alcune funzioni saranno limitate."
        )
    else:
        say("Tutto pronto: puoi lanciare la scansione.")
    return 0
