"""Command-line interface for ``osintr``.

``main`` keeps the historical flags (``osintr <target> --pdf ...``);
``main_ext`` keeps the ``case``/``addr``/``report``/``selftest`` subcommands that
used to live in ``python -m osintr_ext``.  Both build the runtime through
``osintr.app`` and never create HTTP clients or processes themselves.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from . import VERSION
from .cli_new import NEW_COMMANDS
from .cli_parser import ItalianArgumentParser, float_range, int_range
from .app import Runtime, build_runtime
from .config import Config
from .domain.targets import Target, TargetType, acquire_targets, classify
from .persistence.archive import load_cached_scan, load_last_n_scans, report_paths
from .persistence.checkpoints import FileCheckpointStore
from .persistence.pivot_checkpoint import (
    clear_pivot_checkpoint,
    execution_fingerprint,
    load_pivot_checkpoint,
    save_pivot_checkpoint,
)
from .persistence.json_store import (
    JsonStore,
    read_result,
    write_json_atomic,
)
from .persistence.reports import (
    persist_site_findings,
    render_pdf_atomic,
    resolve_pdf_path,
    write_report,
)
from .presentation.markdown import generate_markdown_report
from .presentation.terminal import (
    print_correlation_report,
    print_diff,
    print_tree_summary,
)
from .use_cases.correlate import CorrelationWorkflow, load_all_reports
from .use_cases.diff import compute_diff
from .use_cases.follow_leads import investigate_recursive
from .use_cases.scan_network import (
    NetworkEntry,
    build_network_case,
    provenance_edges_for_targets,
)


def _ofac_reason(cache: Any) -> str:
    """Motivo reale del mancato download OFAC (prima veniva nascosto)."""

    from .providers.errors import translate_provider_error

    errors = cache.source_status.get("ofac", {}).get("errors") or []
    lines = [
        f"    motivo: {translate_provider_error('ofac', 0, str(item))}"
        for item in errors[:3]
    ]
    return "\n".join(lines) if lines else "    motivo: nessun dettaglio disponibile"


def build_parser() -> argparse.ArgumentParser:
    parser = ItalianArgumentParser(
        prog="osintr",
        description="Tool OSINT per domini, email, numeri di telefono, username, CNPJ e Partite IVA.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
ESEMPI D'USO:

  Prima di tutto, configura le chiavi API una volta sola (opzionale, ma evita di
  doverle reimpostare ad ogni sessione con 'export'):
    osintr --setup

  Scansione singola (comportamento base):
    osintr esempio.com
    osintr nome@esempio.com
    osintr +391234567890
    osintr username123
    osintr 12.345.678/0001-90        (CNPJ brasiliano)
    osintr IT02117980405             (Partita IVA italiana/UE)

  Modalità ricorsiva (--follow-leads): dopo la scansione, segue automaticamente
  sottodomini reali, typosquat registrati, CNPJ/PIVA trovati in pagina, domini
  nascosti nelle email, username social ufficiali e reverse-IP significativi
  (scarta l'hosting condiviso di massa), fino alla profondità scelta:
    osintr esempio.com --follow-leads
    osintr esempio.com --follow-leads --max-depth 2 --max-leads 6
    osintr esempio.com --follow-leads --resume    (riprende un'esecuzione interrotta)

  Pivot automatico (--pivot): dal target estrae le entità collegate trovate
  dagli scanner (società dichiarata, email, telefoni, wallet, soci/gerenti,
  domini) e le scansiona a cascata con budget controllato, poi mostra albero,
  correlazioni e verdetto di rete motivato:
    osintr --pivot esempio.com
    osintr esempio.com --pivot --depth 2 --max-targets 25 --budget-seconds 900
    osintr --targets esempio.com 12.345.678/0001-90 --pivot --pdf-network rete.pdf

  Modalità correlazione (--correlate): analizza tutti i report già salvati e trova
  collegamenti nascosti tra i target (stesso CNPJ, wallet, telefono, IP, ecc.):
    osintr --correlate                          (analizza solo l'archivio esistente)
    osintr esempio.com --correlate              (scansiona esempio.com, poi correla con l'archivio)
    osintr esempio.com --follow-leads --correlate   (scansiona + diramazioni + correlazione finale)

  Monitoraggio nel tempo (--diff): rilancia una scansione già fatta in passato e
  mostra solo cosa è cambiato da allora (nuovo sottodominio, nuovo typosquat
  registrato, membri Telegram, ecc.):
    osintr esempio.com --diff

  Report leggibile da un JSON già salvato, senza rifare la scansione:
    osintr --report ./osint_reports/esempio.com_20260101_120000.json

  Rapporto PDF tecnico-forense (solo domini; richiede reportlab):
    osintr esempio.com --pdf                       (salva <output>/<target>_<data>.pdf)
    osintr esempio.com --pdf rapporto.pdf --pdf-lang en --reporter-country IT
    osintr esempio.com --pdf --tx 0x... --tx-chain bsc --evidence screenshot.png --pdf-ofac
    osintr --report ./osint_reports/esempio.com_20260101_120000.json --pdf

  Rapporto di rete con target di tipi misti in un solo comando (richiede reportlab):
    osintr --targets esempio.com "Nome Cognome" nome@esempio.com +391234567890 12.345.678/0001-90 0xAbC... --pdf-network rete.pdf --pdf-ofac --analyst "Analista" --case-ref CASO-001
    (triangolazione e ricostruzione movimenti NON fanno parte di questa scansione:
    richiedono dati di celle/posizioni in possesso legittimo e restano comandi
    separati con gate di autorizzazione: 'osintr radio triangulate' e
    'osintr movement reconstruct')

  Grafo HTML interattivo ed export interoperabili (offline, file unico):
    osintr esempio.com --html
    osintr --pivot esempio.com --html-network rete.html --export-format stix
    osintr --report ./osint_reports/pivot_esempio.json --html --export-format misp
    osintr export stix ./osint_reports/esempio.com_20260101_120000.json
    osintr case export CASO-001 --format html

  Preset indagine e tool esterni (opt-in, PC/VM):
    osintr --preset scam-domain esempio.com --case-ref CASO-001
    osintr --preset crypto-company esempio.com
    osintr --preset wallet 0xAbC...
    osintr esempio.com --external-preset passive
    osintr esempio.com --external-tools subfinder,nuclei --authorized-active
    (tool attivi solo su target propri/autorizzati; assenti su iPhone = saltati)

  Altre opzioni utili:
    osintr esempio.com --no-analyze             (salta la sintesi AI Gemini, più veloce)
    osintr esempio.com --output ./report_caso    (cartella di output personalizzata)
""",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="dominio, email, telefono, username, CNPJ o Partita IVA. Opzionale con --setup, --correlate o --report.",
    )
    parser.add_argument(
        "--output",
        default="./osint_reports",
        help="cartella di output (default ./osint_reports)",
    )
    parser.add_argument(
        "--no-analyze",
        action="store_true",
        help="salta la sintesi automatica AI (Gemini/Groq/OpenRouter)",
    )
    parser.add_argument(
        "--follow-leads",
        action="store_true",
        help="segue automaticamente le diramazioni (sottodomini, typosquat, CNPJ/PIVA trovati, reverse-IP significativi) fino alla profondità massima",
    )
    parser.add_argument(
        "--max-depth",
        type=int_range(0, label="--max-depth"),
        default=1,
        help="profondità massima delle diramazioni con --follow-leads (default 1)",
    )
    parser.add_argument(
        "--max-leads",
        type=int_range(1, label="--max-leads"),
        default=3,
        help="numero massimo di diramazioni seguite per ogni target (default 3)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="con --follow-leads o --pivot: riprende un'esecuzione precedente interrotta, ricaricando dalla cache/checkpoint i target già completati invece di rifarli",
    )
    parser.add_argument("--fast", action="store_true", help="modalita' rapida opt-in: fonti saltate dichiarate nel report; verdetto non confrontabile con scansione full; default full completo")
    parser.add_argument("--full", action="store_true", help="scansione completa (default): tutte le fonti, timeout lunghi, correttezza prima della velocita'")
    parser.add_argument(
        "--workers",
        type=int_range(1, 16, "--workers"),
        default=4,
        help="scansioni/provider indipendenti in parallelo (default 4, max 16; 1 = sequenziale, prudente su iPhone)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="disattiva la cache locale SQLite delle risposte HTTP idempotenti (~/.osintr/cache.db)",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="ignora la cache in lettura e la riscrive con risposte fresche",
    )
    parser.add_argument(
        "--evidence-bundle",
        action="store_true",
        help="opt-in: per ogni dominio scansionato salva un bundle prove verificabile (snapshot HTML, header redatti, hash SHA-256, manifest, screenshot urlscan solo se disponibile) in <output>/evidenze/",
    )
    parser.add_argument(
        "--verify-evidence",
        metavar="DIR",
        default=None,
        help="verifica offline un bundle prove (cartella o manifest.json): hash, dimensioni, extra, poi esce",
    )
    parser.add_argument(
        "--expected-manifest-sha256",
        metavar="HASH",
        default=None,
        help="con --verify-evidence: hash manifest conservato fuori dal bundle (ancora esterna)",
    )
    parser.add_argument(
        "--pivot",
        action="store_true",
        help="pivot automatico a cascata: dal target (o dai --targets) estrae entità collegate "
        "(email, telefoni, domini, CNPJ/NIF/PIVA, wallet, username, soci/gerenti da registro) "
        "e le scansiona automaticamente con budget controllato; albero, correlazioni e "
        "verdetto di rete motivato. Sintesi AI disattivata in questa modalità",
    )
    parser.add_argument(
        "--depth",
        type=int_range(0, label="--depth"),
        default=2,
        help="con --pivot: profondità massima della cascata (default 2)",
    )
    parser.add_argument(
        "--max-targets",
        type=int_range(1, label="--max-targets"),
        default=25,
        help="con --pivot: numero massimo di target scansionati in totale (default 25)",
    )
    parser.add_argument(
        "--budget-seconds",
        type=float_range(0, exclusive_minimum=True, label="--budget-seconds"),
        default=3600.0,
        help="con --pivot: budget di tempo totale in secondi (default 3600; sottodomini scansionati completi)",
    )
    parser.add_argument(
        "--target-timeout",
        type=float_range(0, label="--target-timeout"),
        default=None,
        help="con --pivot: timeout target successivi in secondi (default 240); seed e sottodomini completi almeno 600, 0 = nessun timeout",
    )
    parser.add_argument(
        "--correlate",
        action="store_true",
        help="analizza tutti i report già salvati nella cartella di output e trova collegamenti nascosti tra i target (stesso CNPJ, wallet, telefono, IP, ecc.). Se combinato con un target, scansiona prima quello e poi lo confronta con l'archivio esistente.",
    )
    parser.add_argument(
        "--min-shared",
        type=int_range(2, label="--min-shared"),
        default=2,
        help="con --correlate: numero minimo di target che devono condividere un identificatore per essere segnalati (default 2)",
    )
    parser.add_argument(
        "--setup",
        action="store_true",
        help="avvia il wizard di configurazione: salva le chiavi API una volta sola in ~/.osintr/config.json, senza bisogno di 'export' ad ogni sessione; nel wizard puoi anche rimuovere una chiave digitando «rimuovi»",
    )
    parser.add_argument(
        "--check-keys",
        action="store_true",
        help="prova le chiavi API configurate (AbuseIPDB, Shodan, Netlas, Censys) con una richiesta di test e mostra l'esito e il messaggio del servizio, senza mai stampare la chiave",
    )
    parser.add_argument(
        "--gemini-test",
        action="store_true",
        help="prova live di Gemini con un'analisi minima (nessun dato reale): stampa modello usato, latenza in secondi ed esito; richiede GOOGLE_API_KEY (vedi --setup)",
    )
    parser.add_argument(
        "--ai-test",
        action="store_true",
        help="prova live di tutti i provider AI configurati (Gemini, Groq, OpenRouter) con un'analisi minima (nessun dato reale): stampa provider, modello usato, latenza in secondi ed esito per ciascuno",
    )
    parser.add_argument(
        "--ai-provider",
        choices=["auto", "gemini", "groq", "openrouter"],
        default="auto",
        help="provider AI per la sintesi: auto = catena di fallback Gemini -> Groq -> OpenRouter (default); altrimenti solo il provider indicato",
    )
    parser.add_argument(
        "--ai-explain",
        action="store_true",
        help="opt-in: l'AI spiega in italiano il verdetto gia' calcolato dalle regole (evidenze citate, limiti, prossimi passi). Non cambia punteggio ne' verdetto. Richiede una chiave AI",
    )
    parser.add_argument(
        "--ai-entities",
        action="store_true",
        help="opt-in: l'AI valuta le coppie candidate (nomi simili/stesso nome) con esito strutturato probabile/possibile/improbabile. Consultivo, non crea collegamenti provati",
    )
    parser.add_argument(
        "--ai-pivot",
        action="store_true",
        help="con --pivot, opt-in: durante la cascata l'AI propone pertinenza/motivazioni citate dei target scoperti e riordina solo dentro fasce deterministiche (profondita'/forza/classe); inclusione, tetti, budget e verdetto restano a regole, fallback identico senza IA. A fine cascata anche ranking/falsi positivi suggeriti",
    )
    parser.add_argument(
        "--ai-advanced",
        action="store_true",
        help="opt-in: IA avanzata strutturata (confronto fonti/contraddizioni, risoluzione entita'/omonimie, prossimi pivot motivati, controllo qualita' report, sintesi caso) con citazioni validate; con --pivot include la priorita' IA in cascata entro fasce a regole. Catena Gemini -> Groq -> OpenRouter con fallback; non cambia punteggio ne' verdetto",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"osintr {VERSION}",
        help="mostra la versione di osintr e esce",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="demo offline senza chiavi e senza rete: caso campione con verdetto motivato, poi esce",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="mostra i dettagli tecnici degli errori (senza --verbose vedi solo un messaggio in italiano chiaro)",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="controllo pre-scansione: Python e dipendenze, chiavi configurate, rete, modelli AI e spazio disco, con rimedio in italiano per ogni problema trovato",
    )
    parser.add_argument("--doctor-live", action="store_true", help="test live opt-in fonti (probe innocue, rete vera): ok/degraded/blocked/auth/rate_limit, rimedi italiani, nessuna chiave in output")
    parser.add_argument(
        "--report",
        metavar="JSON_FILE",
        default=None,
        help="genera un report Markdown leggibile da un file JSON già salvato, senza rifare la scansione",
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help="dopo la scansione, confronta il risultato con l'ultima scansione precedente dello stesso target e mostra solo cosa è cambiato",
    )
    parser.add_argument(
        "--watch-check",
        action="store_true",
        help="watch manuale: confronta la scansione con l'ultimo snapshot salvato "
        "(~/.osintr/cases.db), mostra i cambiamenti con severità e salva il nuovo "
        "snapshot. Con --case-ref registra anche nel caso. Nessun daemon/invio automatico",
    )
    parser.add_argument("--watch-alerts", action="store_true", help="con --watch-check: salva alert locali in ~/.osintr/watch_alerts.jsonl (nessun invio automatico); implica --watch-check")
    parser.add_argument("--forensic-pdf", nargs="?", const="auto", default=None, metavar="FILE", help="PDF forense singolo target curato da report salvato/scansione (offline, breakdown/timeline/fonti/evidenze/limiti)")
    parser.add_argument("--plugins", default=None, metavar="NOME1,NOME2", help="plugin opt-in abilitati esplicitamente per questa scansione (default: nessuno; vedi osintr plugins list)")
    parser.add_argument("--plugin-dir", action="append", default=None, metavar="DIR", help="directory plugin aggiuntiva (ripetibile); discovery senza esecuzione")
    parser.add_argument("--allow-plugin-network", action="store_true", help="concede per questa esecuzione il permesso network dichiarato dai plugin (fiducia autore richiesta)")
    parser.add_argument("--allow-plugin-filesystem", action="store_true", help="concede per questa esecuzione il permesso filesystem dichiarato dai plugin (fiducia autore richiesta)")
    presetg = parser.add_argument_group("preset indagine e tool esterni (opt-in) ")
    presetg.add_argument(
        "--preset",
        choices=[
            "crypto-company",
            "scam-domain",
            "person",
            "company",
            "wallet",
            "email",
        ],
        default=None,
        help="pipeline indagine nominata: imposta pivot/profondità/evidence/"
        "HTML/AI/tool esterni in modo trasparente (mostra cosa attiva; "
        "i flag espliciti vincono sempre sul preset)",
    )
    presetg.add_argument(
        "--external-tools",
        default=None,
        metavar="TOOL1,TOOL2",
        help="opt-in: esegue tool esterni già installati su PC/VM "
        "(subfinder,httpx,dnsx,amass,bbot,wafw00f,whatweb,theharvester,"
        "sherlock,maigret,exiftool,trufflehog,gitleaks,gowitness; attivi "
        "katana,nuclei,nmap,ffuf,gobuster,wpscan solo con "
        "--authorized-active). Default: nessuno. Su iPhone assenti = saltati",
    )
    presetg.add_argument(
        "--external-preset",
        choices=["passive"],
        default=None,
        help="opt-in: set passivo tool esterni per domini (subfinder, httpx "
        "ProjectDiscovery, dnsx, amass, bbot, wafw00f, whatweb, theHarvester), "
        "solo quelli presenti",
    )
    presetg.add_argument(
        "--authorized-active",
        action="store_true",
        help="autorizzazione esplicita a tool esterni ATTIVI (nuclei, nmap, "
        "ffuf, gobuster, wpscan, katana): usarli SOLO su target propri o "
        "con autorizzazione scritta; senza questo flag vengono saltati",
    )
    presetg.add_argument(
        "--external-timeout",
        type=float_range(0, exclusive_minimum=True, label="--external-timeout"),
        default=120.0,
        help="timeout per singolo tool esterno in secondi (default 120)",
    )
    htmlg = parser.add_argument_group("grafo HTML ed export interoperabili ")
    htmlg.add_argument(
        "--html",
        nargs="?",
        const="auto",
        default=None,
        metavar="FILE",
        help="genera il report HTML interattivo locale (file unico offline, "
        "grafo nodi/archi cliccabile, finding, timeline). Senza valore salva "
        "in cartella di output. Con --report/--demo lavora offline dai dati salvati",
    )
    htmlg.add_argument(
        "--html-network",
        nargs="?",
        const="auto",
        default=None,
        metavar="FILE",
        help="con --targets o --pivot: report HTML di rete con grafo, "
        "correlazioni e verdetto di rete (file unico offline)",
    )
    htmlg.add_argument(
        "--export-format",
        action="append",
        choices=["stix", "misp", "csv", "json", "jsonl", "graphml"],
        default=None,
        metavar="FORMATO",
        help="export interoperabile aggiuntivo (ripetibile): stix (STIX 2.1), "
        "misp, csv (entita'), json (modello grafo), jsonl "
        "(timeline/finding), graphml (Gephi/yEd). Da file salvati: "
        "osintr export stix report.json",
    )
    htmlg.add_argument(
        "--csv-section",
        choices=["entities", "findings", "correlations"],
        default="entities",
        help="sezione per --export-format csv (default entities)",
    )
    htmlg.add_argument(
        "--tlp",
        choices=["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"],
        default="TLP:AMBER",
        help="marking TLP per export STIX/MISP (default TLP:AMBER)",
    )
    pdfg = parser.add_argument_group("rapporto PDF tecnico-forense ")
    pdfg.add_argument(
        "--pdf",
        nargs="?",
        const="auto",
        default=None,
        metavar="FILE",
        help="genera un rapporto PDF tecnico-forense (solo domini). Senza valore salva in cartella di output. "
        "Con --report genera il PDF da un JSON gia' salvato (ripete in modo passivo le verifiche su sito e blockchain)",
    )
    pdfg.add_argument(
        "--pdf-lang",
        choices=["it", "en"],
        default="it",
        help="lingua del PDF (default it)",
    )
    pdfg.add_argument(
        "--pdf-no-redact",
        action="store_true",
        help="NON abbreviare indirizzi e TxID nel PDF (solo per copie riservate alle autorita')",
    )
    pdfg.add_argument(
        "--targets",
        nargs="+",
        metavar="TARGET",
        help="scansiona più target di tipi misti insieme (domini, email, telefoni, "
        "nomi di persona tra virgolette, CNPJ, IBAN, wallet EVM/TRON) e genera un "
        "rapporto di rete unico con --pdf-network (incrocia IP, wallet, società/VAT "
        "e nameserver condivisi tra i target)",
    )
    pdfg.add_argument(
        "--pdf-network",
        nargs="?",
        const="auto",
        default=None,
        metavar="FILE",
        help="con --targets: genera il rapporto di rete combinato invece dei singoli PDF per target",
    )
    pdfg.add_argument(
        "--pdf-no-discover",
        action="store_true",
        help="nel PDF non leggere gli endpoint/pagine citati dal sito (meno richieste al sito, meno indirizzi trovati)",
    )
    pdfg.add_argument(
        "--pdf-ofac",
        action="store_true",
        help="controlla gli indirizzi crypto sulla lista OFAC SDN",
    )
    pdfg.add_argument(
        "--tx",
        metavar="HASH",
        help="hash della transazione EVM del versamento/prelievo della vittima",
    )
    pdfg.add_argument(
        "--tx-chain",
        default="bsc",
        choices=["bsc", "eth", "polygon", "arbitrum", "base", "optimism", "avalanche"],
        help="rete della transazione --tx (default bsc)",
    )
    pdfg.add_argument(
        "--evidence",
        action="append",
        metavar="FILE",
        help="file di prova da hashare (SHA-256) nel PDF; ripetibile",
    )
    pdfg.add_argument("--analyst", help="nome dell'analista nel PDF")
    pdfg.add_argument("--case-ref", help="riferimento pratica nel PDF")
    pdfg.add_argument(
        "--pdf-vat",
        metavar="VAT",
        help="partita IVA/NIF/CNPJ da verificare nel PDF (es. PT512345678), se lo script non la "
        "ricava da solo dal sito",
    )
    pdfg.add_argument(
        "--pdf-country",
        metavar="CC",
        help="paese della società (ISO a 2 lettere, es. PT): attiva VIES/GLEIF e la verifica "
        "geografica dell'indirizzo registrato, quando il sito non lo rivela da solo",
    )
    pdfg.add_argument(
        "--pdf-incorporated",
        metavar="YYYY-MM-DD",
        help="data di costituzione della società da un registro ufficiale (per il controllo società "
        "molto recente)",
    )
    pdfg.add_argument(
        "--reporter-country",
        metavar="CC",
        help="paese di chi segnala (es. IT): sceglie le autorita' indicate nel PDF. "
        "Se omesso, viene chiesto una volta e salvato (vedi anche --setup)",
    )
    return parser


Printer = Callable[..., None]


# Dettagli tecnici visibili solo con --verbose (vedi main): senza, l'utente
# vede solo messaggi in italiano chiaro, mai nomi di eccezioni o testi grezzi.
_VERBOSE = False


def _tech(exc: BaseException) -> str:
    """Dettaglio tecnico di un errore, solo con --verbose (altrimenti vuoto)."""

    return f" (dettaglio tecnico: {type(exc).__name__}: {exc})" if _VERBOSE else ""


def _say(*parts: object, **kwargs: Any) -> None:
    print(*parts, **kwargs)


def _load_pdf_renderer() -> Any | None:
    """Import the PDF renderer lazily with a clear message if reportlab is unusable."""

    try:
        from .presentation import pdf

        return pdf
    except ImportError as exc:
        print(
            "[!] Generatore PDF non disponibile: reportlab non utilizzabile.\n"
            "    Installa una versione compatibile:  pip install reportlab"
            f"{_tech(exc)}",
            file=sys.stderr,
        )
        return None


def acquire_first(raw: str | Sequence[str]) -> Target:
    return classify(acquire_targets(raw)[0])


def requested_external_tools(args: Any) -> list[str]:
    """Tool esterni richiesti da --external-tools/--external-preset/preset."""

    tools: list[str] = []
    raw = getattr(args, "external_tools", None)
    if isinstance(raw, (list, tuple)):
        tools.extend(str(item).strip().lower() for item in raw if str(item).strip())
    elif raw:
        tools.extend(
            part.strip().lower() for part in str(raw).split(",") if part.strip()
        )
    if getattr(args, "external_preset", None) == "passive":
        from .sources.external_tools import PASSIVE_PRESET_TOOLS

        for key in PASSIVE_PRESET_TOOLS:
            if key not in tools:
                tools.append(key)
    return tools


def attach_external_tools(
    args: Any, target: Target, data: dict[str, Any]
) -> dict[str, Any] | None:
    """Tool esterni opt-in: sezione persistita, verdetto ricalcolato.

    Default spenti. Attivi solo con --authorized-active (avvertenza
    legale stampata). Assenti (iPhone/iSH) = saltati con nota, mai
    bloccanti. Finding/entita' importati con fonte tool+versione.
    """

    tools = requested_external_tools(args)
    if not tools:
        return None
    from .sources.external_tools import ACTIVE_WARNING, run_external_tools

    if getattr(args, "authorized_active", False):
        print(f"[!] {ACTIVE_WARNING}")
    try:
        section = run_external_tools(
            target.normalized,
            target.type,
            tools,
            authorized_active=bool(getattr(args, "authorized_active", False)),
            timeout=max(1.0, float(getattr(args, "external_timeout", 120.0))),
        )
    except Exception as exc:
        print(f"[!] Tool esterni non eseguiti per {target.normalized}.{_tech(exc)}")
        return None
    data["external_tools"] = section
    for entry in section.get("tools", []):
        print(
            f"Tool esterno {entry.get('tool')}: {entry.get('status')}"
            + (f" ({entry.get('summary')})" if entry.get("summary") else "")
            + (f" — {entry.get('note')}" if entry.get("note") else "")
        )
    # Verdetto ricalcolato con i finding importati persistiti.
    try:
        from .analysis.verdict import compute_verdict

        data["verdict"] = compute_verdict(data)
    except Exception:
        pass
    return section


def attach_plugins(args: Any, target: Target, data: dict[str, Any]) -> dict[str, Any] | None:
    raw = getattr(args, "plugins", None)
    if not raw:
        return None
    names = [x.strip() for x in str(raw).split(",") if x.strip()]
    if not names:
        return None
    try:
        from .plugins import discover_plugins, read_enable_list, run_plugins
        enabled = tuple(dict.fromkeys((*read_enable_list(), *names)))
        discovery = discover_plugins(getattr(args, "plugin_dir", None) or (), enabled=enabled)
        report = run_plugins(discovery.plugins, data, enabled=names, target_type=target.type, target=target.normalized, allow_network=bool(getattr(args,"allow_plugin_network",False)), allow_filesystem=bool(getattr(args,"allow_plugin_filesystem",False)))
        found = {plugin.name for plugin in discovery.plugins}
        unknown_errors = [
            {"plugin": name, "error": f"plugin {name} non trovato (discovery senza esecuzione: controlla nome e --plugin-dir)"}
            for name in names if name not in found
        ]
        section = {"results":[r.to_dict() for r in report.results],"errors":unknown_errors + list(report.errors),"skipped":list(report.skipped),"discovery_errors":list(discovery.errors)}
        data["plugins"] = section
        findings = data.setdefault("findings", [])
        if isinstance(findings, list):
            for result in report.results:
                findings.extend(f.to_dict() for f in result.findings)
        for result in report.results:
            print(f"Plugin {result.plugin}: {len(result.findings)} finding")
        for error in report.errors:
            print(f"[!] Plugin {error.get('plugin')}: {error.get('error')}")
        from .analysis.verdict import compute_verdict
        data["verdict"] = compute_verdict(data)
        return section
    except Exception as exc:
        print(f"[!] Plugin non eseguiti per {target.normalized}.{_tech(exc)}")
        return None


def scan_one(
    rt: Runtime,
    target: Target,
    do_analyze: bool,
    sanctions: Any = None,
    args: Any = None,
) -> dict[str, Any]:
    data = dict(rt.dispatcher(sanctions).scan(target, do_analyze))
    data.setdefault("target_raw", target.raw)
    data.setdefault("target_normalized", target.normalized)
    if target.classification_reason:
        data.setdefault("classification_reason", target.classification_reason)
    if args is not None:
        attach_external_tools(args, target, data)
        attach_plugins(args, target, data)
    try:
        from .analysis.timeline_extract import extract_timeline

        data["timeline"] = extract_timeline(data)
    except Exception:
        pass  # la timeline è un extra: mai bloccare la scansione
    return data


def record_case_and_watch(
    args: Any,
    target_normalized: str,
    target_type: str,
    data: Mapping[str, Any],
    json_path: str | None,
    kind: str = "scansione",
) -> None:
    """Registra nel caso (--case-ref) e/o watch (--watch-check), mai bloccante."""

    case_ref = (getattr(args, "case_ref", None) or "").strip()
    watch = bool(getattr(args, "watch_check", False) or getattr(args, "watch_alerts", False))
    if not case_ref and not watch:
        return
    try:
        from .persistence.cases import CaseStore

        store = CaseStore()
        if case_ref:
            store.record_scan(
                case_ref, target_normalized, target_type, data, json_path or "", kind
            )
            print(f"Registrato nel caso {case_ref} (~/.osintr/cases.db)")
        if watch:
            from .analysis.watch import diff_states, render_watch_diff, snapshot_state

            state = snapshot_state(data)
            previous = store.latest_snapshot(target_normalized)
            if previous:
                diff = diff_states(previous["state"], state)
                print("\n" + render_watch_diff(diff))
                safe = re.sub(r"[^a-zA-Z0-9._+-]", "_", target_normalized)
                watch_path = os.path.join(
                    args.output,
                    f"watch_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                )
                write_json_atomic(watch_path, diff)
                print(f"Diff watch salvato in: {watch_path}")
                if getattr(args, "watch_alerts", False):
                    from .analysis.watch_alerts import build_watch_alert, save_watch_alert
                    alert = save_watch_alert(build_watch_alert(diff, case_ref))
                    if alert:
                        print(f"Alert watch locale salvato: {alert.get('id')} [{alert.get('severita')}] (nessun invio automatico)")
                if case_ref:
                    store.record_event(
                        case_ref,
                        "watch",
                        target_normalized,
                        target_type,
                        f"watch: {len(diff['changes'])} cambiamenti",
                        watch_path,
                        {"changed": diff["changed"]},
                    )
            else:
                print(
                    f"\nWATCH {target_normalized}: primo snapshot salvato, "
                    "il confronto parte dalla prossima scansione con --watch-check."
                )
            store.save_snapshot(target_normalized, state, case_ref, json_path or "")
    except Exception as exc:
        print(
            f"[!] registrazione caso/watch non riuscita: controlla che "
            f"~/.osintr sia scrivibile.{_tech(exc)}"
        )


def _meta_from_args(args: Any, rt: Runtime) -> dict[str, Any]:
    country = getattr(args, "reporter_country", None) or rt.config.reporter_country()
    meta = {
        "analyst": getattr(args, "analyst", None),
        "case_ref": getattr(args, "case_ref", None),
        "reporter_country": country,
        "redact": not getattr(args, "pdf_no_redact", False),
        "report_version": "1.0",
    }
    return {k: v for k, v in meta.items() if v}


def generate_forensic_pdf(
    rt: Runtime,
    data: Any,
    pdf_path: str,
    args: Any,
    offline: bool = False,
    json_path: str | None = None,
) -> str | None:
    """PDF for a domain scan. Returns the path, or ``None`` (JSON is never lost).

    Con ``json_path`` i finding live del caso forense vengono persistiti nel
    JSON del target (``site_findings``), cosi' la rigenerazione offline li
    ritrova invece di perderli.
    """

    renderer = _load_pdf_renderer()
    if renderer is None:
        return None
    from .use_cases.scan_case import case_from_scan, case_from_scan_offline

    if not isinstance(data, dict) or data.get("type") != "domain":
        print(
            "[!] Il rapporto PDF forense è disponibile solo per i target di tipo dominio."
        )
        return None
    redact = not getattr(args, "pdf_no_redact", False)
    lang = getattr(args, "pdf_lang", "it")
    if offline:
        try:
            case = case_from_scan_offline(
                data,
                lang=lang,
                meta={
                    "analyst": getattr(args, "analyst", None),
                    "redact": redact,
                    "case_ref": getattr(args, "case_ref", None),
                },
            )
            render_pdf_atomic(renderer.render, case, pdf_path, lang=lang, redact=redact)
        except Exception as exc:
            print(f"[!] PDF offline non generato: riprova più tardi.{_tech(exc)}")
            return None
        print(f"Rapporto PDF offline: {pdf_path} (nessuna nuova scansione eseguita)")
        return pdf_path

    sanctions = None
    if getattr(args, "pdf_ofac", False):
        loaded = rt.load_sanctions()
        status = loaded.source_status.get("ofac", {}).get("status")
        if status in ("verified", "stale"):
            sanctions = loaded
            if status == "stale":
                print("[!] lista OFAC non aggiornata (cache scaduta): esito indicativo")
        else:
            print(
                "[!] lista OFAC non scaricabile: controllo sanzioni sugli indirizzi saltato"
            )
            print(_ofac_reason(loaded))
            sanctions = loaded  # keeps the explicit failure state in the case
    print(
        "\nCostruzione del rapporto PDF (analisi passiva aggiuntiva di sito, indirizzi e flussi on-chain)..."
    )
    try:
        case = case_from_scan(
            data,
            rt.forensic_case(sanctions),
            lang=lang,
            tx=getattr(args, "tx", None),
            tx_chain=getattr(args, "tx_chain", "bsc"),
            evidence=tuple(getattr(args, "evidence", None) or ()),
            meta=_meta_from_args(args, rt),
            etherscan_key=rt.api_key("ETHERSCAN_API_KEY"),
            discover=not getattr(args, "pdf_no_discover", False),
            country=getattr(args, "pdf_country", None),
            vat=getattr(args, "pdf_vat", None),
            incorporated=getattr(args, "pdf_incorporated", None),
            progress=lambda m: print(f"  {m}", flush=True),
        )
        case_json = os.path.splitext(pdf_path)[0] + "_caso.json"
        write_json_atomic(case_json, case)
        if json_path:
            try:
                persist_site_findings(json_path, case["findings"])
            except Exception as exc:  # il PDF resta valido anche se il JSON non si aggiorna
                print(
                    f"[!] finding live non persistiti in {json_path}: "
                    f"controlla che la cartella sia scrivibile.{_tech(exc)}"
                )
        render_pdf_atomic(renderer.render, case, pdf_path, lang=lang, redact=redact)
    except Exception as exc:  # the PDF is an extra: never lose the saved report
        print(f"[!] PDF non generato: riprova più tardi.{_tech(exc)}")
        return None
    level = case["assessment"]
    print(
        f"Rapporto PDF: {pdf_path}\n  caso (modificabile, rigenerabile con osintr_ext report): {case_json}\n"
        f"  valutazione automatica: {level['level'].upper()} (punteggio {level['score']}) - da rivedere a mano"
    )
    return pdf_path


def run_report_generation(json_path: str) -> str | None:
    if not os.path.exists(json_path):
        print(f"File non trovato: {json_path}")
        return None
    try:
        data = read_result(json_path)
    except ValueError:
        print(f"Il file {json_path} non è un JSON valido.")
        return None
    except OSError as exc:
        print(
            f"Impossibile leggere {json_path}: "
            f"controlla che il file sia leggibile.{_tech(exc)}"
        )
        return None
    out_path = os.path.splitext(json_path)[0] + "_report.md"
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(generate_markdown_report(data))
    print(f"Report leggibile generato: {out_path}")
    return out_path


def run_correlation(
    output_dir: str, min_shared: int = 2, args: Any = None
) -> None:
    if not os.path.isdir(output_dir):
        print(f"Cartella non trovata: {output_dir}")
        return
    reports = load_all_reports(report_paths(output_dir), JsonStore())
    if not reports:
        print(f"Nessun report valido trovato in {output_dir}")
        return
    correlations, _ = CorrelationWorkflow(min_shared).run(reports)
    print_correlation_report(correlations, len(reports))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    corr_path = os.path.join(output_dir, f"correlazioni_{stamp}.json")
    write_json_atomic(
        corr_path,
        {
            "total_targets_analyzed": len(reports),
            "targets": sorted(reports.keys()),
            "correlations": correlations,
        },
    )
    print(f"\nRisultati salvati anche in: {corr_path}")
    if args is not None and wants_graph_exports(args, network=True):
        from .analysis.graph_model import model_from_reports

        write_graph_exports(
            model_from_reports(
                reports,
                correlations,
                title="Correlazioni archivio",
                case_ref=getattr(args, "case_ref", "") or "",
                analyst=getattr(args, "analyst", "") or "",
            ),
            args,
            "correlazioni",
            network=True,
        )


def run_diff(target: str, output_dir: str) -> None:
    scans = load_last_n_scans(target, output_dir, n=2)
    if len(scans) < 2:
        print(
            f"Servono almeno 2 scansioni salvate di '{target}' per fare un confronto - trovate {len(scans)}."
        )
        print("Rilancia una nuova scansione dello stesso target e riprova.")
        return
    (_, old_data), (_, new_data) = scans
    diff = compute_diff(old_data, new_data)
    print_diff(diff, target)
    safe = re.sub(r"[^a-zA-Z0-9._+-]", "_", target)
    path = os.path.join(
        output_dir, f"diff_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    )
    write_json_atomic(path, diff)
    print(f"Diff completo salvato in: {path}")


def run_follow_leads(rt: Runtime, target: Target, args: Any, do_analyze: bool) -> None:
    # Come in run_single_scan: i report salvati durante l'esplorazione
    # diventano dati di registro già raccolti per i target successivi.
    rt.prior_reports_dir = args.output
    store = JsonStore()
    checkpoints = FileCheckpointStore(args.output, rt.clock)
    resume_cache = None
    if args.resume:
        checkpoint = checkpoints.load(target.normalized)
        if checkpoint:
            resume_cache = set(checkpoint.get("visited", []))
            print(
                f"Ripresa da checkpoint: {len(resume_cache)} target già completati verranno caricati dalla cache\n"
            )
        else:
            print("Nessun checkpoint trovato per questo target - si parte da zero.\n")
    print(
        f"Modalità ricorsiva attiva: profondità massima {args.max_depth}, max {args.max_leads} diramazioni per target\n"
    )

    def scanner(target: str, target_type: str, do_analyze: bool) -> Mapping[str, Any]:
        child = classify(acquire_targets(target)[0])
        return scan_one(rt, child, do_analyze, args=args)

    def persist(value: str, data: Any) -> dict[str, str]:
        json_path, txt_path = write_report(data, value, args.output)
        return {"report_json": json_path, "report_txt": txt_path}

    tree = investigate_recursive(
        target.normalized,
        target.type,
        args.max_depth,
        args.max_leads,
        do_analyze,
        scanner=scanner,
        checkpoint_store=checkpoints,
        persist_scan=persist,
        load_scan=lambda value: load_cached_scan(value, args.output),
        resume_cache=resume_cache,
    )
    checkpoints.clear(target.normalized)
    safe = re.sub(r"[^a-zA-Z0-9._+-]", "_", target.normalized)
    tree_path = os.path.join(
        args.output, f"albero_{safe}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    )
    store.write(tree_path, tree)
    print("\n" + "=" * 60)
    print("ALBERO DI INVESTIGAZIONE")
    print("=" * 60)
    print_tree_summary(tree)
    print(f"\nAlbero completo salvato in: {tree_path}")
    print(f"Report individuali salvati in: {args.output}/")
    if args.pdf:
        root_data = load_cached_scan(target.normalized, args.output)
        if root_data:
            generate_forensic_pdf(
                rt,
                root_data,
                resolve_pdf_path(args.pdf, target.normalized, args.output),
                args,
            )
        else:
            print(
                "[!] PDF non generato: report del target radice non trovato nella cartella di output"
            )


def attach_ai_insights(
    rt: Runtime,
    args: Any,
    data: dict[str, Any],
    *,
    reports: Mapping[str, Mapping[str, Any]] | None = None,
    correlations: Sequence[Mapping[str, Any]] = (),
    entities: Sequence[Mapping[str, Any]] = (),
    print_section: bool = True,
) -> dict[str, Any] | None:
    """Sezioni AI opt-in (--ai-explain/--ai-entities/--ai-pivot/--ai-advanced).

    L'AI propone/spiega; punteggio e verdetto a regole non cambiano mai.
    Senza flag non fa nulla; senza chiave AI registra lo skip in italiano.
    """

    want_explain = bool(getattr(args, "ai_explain", False))
    want_entities = bool(getattr(args, "ai_entities", False))
    want_pivot = bool(getattr(args, "ai_pivot", False))
    want_advanced = bool(getattr(args, "ai_advanced", False))
    if not (want_explain or want_entities or want_pivot or want_advanced):
        return None
    from .analysis.ai_insights import (
        advanced_analysis,
        entity_candidates,
        explain_verdict,
        render_ai_section,
        resolve_entities,
        suggest_pivots,
    )

    chain = rt.ai_sources()
    block: dict[str, Any] = {}
    if want_explain:
        block["explain"] = explain_verdict(chain, data)
    if want_entities:
        candidates = entity_candidates(reports or {}, correlations)
        block["entities"] = resolve_entities(
            chain,
            candidates,
            evidence={
                "correlations": list(correlations)[:20],
                "targets": sorted((reports or {}).keys()),
            },
        )
    if want_pivot:
        block["pivot_suggestion"] = suggest_pivots(chain, entities)
    if want_advanced:
        block["advanced"] = advanced_analysis(
            chain,
            data,
            reports=reports,
            correlations=correlations,
            entities=entities,
        )
    for section in block.values():
        if isinstance(section, dict) and section.get("provider"):
            block["provider"] = section["provider"]
            block["model_used"] = section.get("model_used")
            break
    data["ai_insights"] = block
    if print_section:
        print("\n" + "=" * 60)
        print(render_ai_section(block))
    return block


def attach_evidence_bundle(
    rt: Runtime, args: Any, target: Target, data: dict[str, Any]
) -> dict[str, Any] | None:
    """Bundle prove opt-in per domini: riferimento+hash nel JSON."""

    if not getattr(args, "evidence_bundle", False) or target.type != "domain":
        return None
    from .analysis.evidence import create_evidence_bundle

    screenshot_url = None
    urlscan = data.get("urlscan_search")
    if isinstance(urlscan, Mapping):
        shots = urlscan.get("screenshots")
        if isinstance(shots, list) and shots:
            screenshot_url = str(shots[0])
    try:
        bundle = create_evidence_bundle(
            rt.http,
            target.normalized,
            args.output,
            case_ref=getattr(args, "case_ref", "") or "",
            analyst=getattr(args, "analyst", "") or "",
            urlscan_api_key=rt.api_key("URLSCAN_API_KEY"),
            urlscan_screenshot_url=screenshot_url,
            archived_homepage=data.get("archived_homepage") if isinstance(data.get("archived_homepage"), Mapping) else None,
        )
    except Exception as exc:
        print(f"[!] Bundle prove non creato per {target.normalized}.{_tech(exc)}")
        return None
    data["evidence_bundle"] = bundle
    print(
        f"Bundle prove: {bundle['bundle_dir']} "
        f"(manifest SHA-256 {bundle['manifest_sha256'][:16]}…, "
        f"screenshot: {bundle['screenshot']})"
    )
    return bundle


def resolve_export_path(
    value: str | None, stem: str, output_dir: str, extension: str
) -> str:
    """``auto``/vuoto -> <output>/<stem>_<timestamp>.<ext>; altrimenti FILE."""

    if value and value != "auto":
        return value if value.lower().endswith(extension) else value + extension
    os.makedirs(output_dir, exist_ok=True)
    safe = re.sub(r"[^a-zA-Z0-9._+-]", "_", stem) or "osintr"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(output_dir, f"{safe}_{stamp}{extension}")


def write_graph_exports(
    model: Mapping[str, Any], args: Any, stem: str, *, network: bool = False
) -> list[str]:
    """Scrive HTML (--html/--html-network) ed export --export-format.

    Mai bloccante per la scansione: un errore di scrittura viene
    segnalato in italiano e la scansione resta valida.
    """

    from .analysis.interop_export import render_export

    written: list[str] = []
    html_value = getattr(args, "html_network", None) if network else None
    if html_value is None:
        html_value = getattr(args, "html", None)
    jobs: list[tuple[str, str | None, str]] = []
    if html_value:
        jobs.append(("html", html_value, ".html"))
    extensions = {"stix": ".stix.json", "misp": ".misp.json",
                  "csv": ".csv", "json": ".graph.json", "jsonl": ".jsonl",
                  "graphml": ".graphml"}
    for fmt in dict.fromkeys(getattr(args, "export_format", None) or []):
        if fmt in extensions:
            jobs.append((fmt, "auto", extensions[fmt]))
    for fmt, value, extension in jobs:
        path = resolve_export_path(value, stem, args.output, extension)
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(
                    render_export(model, fmt, tlp=getattr(args, "tlp", "TLP:AMBER"),
                              csv_section=getattr(args, "csv_section", "entities"))
                )
        except Exception as exc:
            print(f"[!] Export {fmt} non scritto in {path}.{_tech(exc)}")
            continue
        written.append(path)
        label = "Report HTML interattivo" if fmt == "html" else f"Export {fmt.upper()}"
        print(f"{label}: {path}")
    return written


def wants_graph_exports(args: Any, *, network: bool = False) -> bool:
    return bool(
        getattr(args, "html", None)
        or (network and getattr(args, "html_network", None))
        or getattr(args, "export_format", None)
    )


def run_pivot(rt: Runtime, seeds: Sequence[str], args: Any) -> dict[str, Any]:
    """Pivot automatico: cascata controllata dai seed, con verdetto di rete."""

    from .use_cases.pivot import PivotConfig, PivotEngine, entity_key, render_pivot_tree

    pivot_started = time.monotonic()
    rt.prior_reports_dir = args.output
    os.makedirs(args.output, exist_ok=True)
    _budget_total = max(1.0, float(getattr(args, "budget_seconds", 3600.0)))
    _ai_wanted = bool(
        getattr(args, "ai_explain", False)
        or getattr(args, "ai_entities", False)
        or getattr(args, "ai_pivot", False)
        or getattr(args, "ai_advanced", False)
    )
    # Budget totale: seed + target + ranking/sintesi IA. La riserva
    # finalizzazione tiene da parte il tempo della sintesi IA finale;
    # le scansioni si fermano prima della deadline totale.
    _ai_reserve = (
        min(60.0, max(10.0, _budget_total * 0.15))
        if _ai_wanted and _budget_total > 60
        else (min(15.0, _budget_total * 0.2) if _ai_wanted else 0.0)
    )
    config = PivotConfig(
        depth=max(0, int(getattr(args, "depth", 2))),
        max_targets=max(1, int(getattr(args, "max_targets", 25))),
        budget_seconds=_budget_total,
        target_timeout=(240.0 if getattr(args, "target_timeout", None) is None else max(0.0, float(args.target_timeout))),
        seed_timeout=(600.0 if getattr(args, "target_timeout", None) is None else (0.0 if float(args.target_timeout) == 0 else max(600.0, float(args.target_timeout)))),
        subdomain_timeout=(600.0 if getattr(args, "target_timeout", None) is None else (0.0 if float(args.target_timeout) == 0 else max(600.0, float(args.target_timeout)))),
        workers=getattr(rt, "workers", 4),
        ai_priority=bool(
            getattr(args, "ai_pivot", False)
            or getattr(args, "ai_advanced", False)
        ),
        finalization_reserve_seconds=_ai_reserve,
        case_ref=(getattr(args, "case_ref", "") or "").strip(),
    )
    print(
        f"Pivot automatico: profondità {config.depth}, max {config.max_targets} "
        f"target, budget totale {config.budget_seconds:.0f} s (seed+target+sintesi IA, riserva sintesi {config.finalization_reserve_seconds:.0f}s, seed max {min(config.seed_timeout or config.budget_seconds, config.budget_seconds * 0.4 if config.depth > 0 and config.max_targets > 1 else config.budget_seconds):.0f}s per lasciare tempo ai target), timeout sottodomini {config.subdomain_timeout:.0f}s / altri {config.target_timeout:.0f}s entro budget. "
        + ("Priorita' IA consultiva attiva; " if config.ai_priority else "Sintesi AI disattivata in cascata; ")
        + "verdetto deterministico dai finding."
    )
    reports: dict[str, dict[str, Any]] = {}
    entries: list[NetworkEntry] = []

    def scanner(value: str, _entity_type: str, partial=None, entity=None) -> Mapping[str, Any]:
        # Il tipo deciso dalla cascata vince sulla riclassificazione dal
        # solo testo: un marchio (company_name) non diventa una persona.
        acquired = acquire_targets(value)[0]
        try:
            forced = TargetType(_entity_type)
        except ValueError:
            forced = None
        target = (
            Target(acquired.raw, acquired.normalized, forced)
            if forced is not None
            else classify(acquired)
        )
        # Runtime separato per target: callback snapshot/progresso non
        # si sovrascrivono tra worker; HTTP/cache restano condivisi.
        from dataclasses import replace as _replace
        local_rt = _replace(rt)
        local_rt.scan_progress = lambda m: print(f"  {m}", flush=True)
        safe_value = re.sub(r"[^a-zA-Z0-9._+-]", "_", value)
        partial_path = os.path.join(args.output, f"{safe_value}_parziale.json")
        last_write = [0.0]
        def persist_partial(snapshot):
            if partial is not None:
                partial(snapshot)
            now = time.monotonic()
            if now - last_write[0] >= 2.0:
                last_write[0] = now
                try: write_json_atomic(partial_path, dict(snapshot))
                except Exception: pass
        local_rt.scan_partial = persist_partial
        # Snapshot iniziale per ogni tipo (username incluso): se la
        # scansione va in timeout senza sezioni completate resta un
        # report parziale su disco, non il vuoto.
        persist_partial({
            "target": target.normalized,
            "type": target.type,
            "target_raw": target.raw,
            "target_normalized": target.normalized,
            "findings": [],
            "errors": [],
            "source_status": {},
            "partial": True,
            "scan_complete": False,
            "partial_reason": "scansione in corso: snapshot iniziale",
            "sections_completed": [],
            "verdict": {
                "verdict": "DA VERIFICARE", "score": 0,
                "reasons": ["scansione in corso o interrotta: copertura insufficiente"],
                "provisional": True,
            },
        })
        data = scan_one(local_rt, target, False, args=args)
        if not data.get("partial"):
            # Scansione completa: il file parziale di un'interruzione
            # precedente non deve restare a sembrare un risultato.
            try:
                os.unlink(partial_path)
            except FileNotFoundError:
                pass
            attach_evidence_bundle(local_rt, args, target, data)
        reports[target.normalized] = data
        return data

    # Checkpoint/resume pivot: dopo ogni nodo si salva lo stato; con
    # --resume i target completati si ricaricano dai report su disco.
    safe_seed = re.sub(r"[^a-zA-Z0-9._+-]", "_", str(seeds[0])) if seeds else "pivot"
    checkpoint_path = os.path.join(args.output, f"pivot_checkpoint_{safe_seed}.json")
    completed: dict[str, str] = {}
    resume_reports: dict[str, Mapping[str, Any]] = {}
    # Impronta dell'esecuzione: seed e opzioni che cambiano coda o
    # scansione. Un checkpoint di un'altra configurazione, troppo
    # vecchio o con report incoerenti non viene riusato (motivo detto).
    checkpoint_fingerprint = execution_fingerprint(
        {
            "seeds": [str(seed) for seed in seeds],
            "depth": config.depth,
            "max_targets": config.max_targets,
            "budget_seconds": config.budget_seconds,
            "target_timeout": config.target_timeout,
            "seed_timeout": config.seed_timeout,
            "ai_priority": config.ai_priority,
            "ai_provider": getattr(args, "ai_provider", None),
            # Opzioni che cambiano contenuto/completamento scansione:
            # un report --fast o con plugin/tool esterni non e'
            # riusabile in una cascata full (e viceversa).
            "fast": bool(getattr(args, "fast", False))
            and not bool(getattr(args, "full", False)),
            "preset": getattr(args, "preset", None),
            "plugins": getattr(args, "plugins", None),
            "plugin_dir": list(getattr(args, "plugin_dir", None) or []),
            "allow_plugin_network": bool(
                getattr(args, "allow_plugin_network", False)
            ),
            "allow_plugin_filesystem": bool(
                getattr(args, "allow_plugin_filesystem", False)
            ),
            "external_tools": getattr(args, "external_tools", None),
            "external_preset": getattr(args, "external_preset", None),
            "authorized_active": bool(
                getattr(args, "authorized_active", False)
            ),
            "external_timeout": getattr(args, "external_timeout", None),
            "no_cache": bool(getattr(args, "no_cache", False)),
            "refresh": bool(getattr(args, "refresh", False)),
            "evidence_bundle": bool(
                getattr(args, "evidence_bundle", False)
            ),
            "case_ref": getattr(args, "case_ref", None),
            "version": VERSION,
        }
    )
    if getattr(args, "resume", False):
        loaded, completed, checkpoint_notes = load_pivot_checkpoint(
            checkpoint_path,
            output_dir=args.output,
            fingerprint=checkpoint_fingerprint,
            key_for=entity_key,
        )
        resume_reports = dict(loaded)
        for note in checkpoint_notes:
            print(f"[!] {note}")
        if resume_reports:
            print(
                f"Resume pivot: {len(resume_reports)} target gia' completati "
                "ricaricati dal checkpoint validato, non riscansionati."
            )
        elif os.path.isfile(checkpoint_path) and not checkpoint_notes:
            print("Checkpoint pivot senza target riutilizzabili: riparto da zero.")

    def on_node(node: Mapping[str, Any], data: Mapping[str, Any] | None) -> None:
        if data is None or node.get("status") not in {"ok", "partial"}:
            return
        key = entity_key(str(node.get("type")), str(node.get("target")))
        report_json = node.get("report_json") or completed.get(key)
        if report_json and node.get("status") == "ok":
            completed[key] = str(report_json)
        if node.get("resumed"):
            # Anche i target ripresi entrano nel rapporto di rete/PDF.
            reports[str(node.get("target"))] = dict(data)
            entries.append(
                NetworkEntry(
                    str(node.get("target")),
                    str(node.get("type")),
                    dict(data),
                    None,
                    str(report_json) if report_json else None,
                )
            )
        try:
            save_pivot_checkpoint(
                checkpoint_path,
                seeds=[str(s) for s in seeds],
                fingerprint=checkpoint_fingerprint,
                completed=completed,
            )
        except Exception:
            pass  # il checkpoint non deve mai bloccare la cascata

    def persist(value: str, data: Mapping[str, Any]) -> dict[str, str]:
        json_path, txt_path = write_report(dict(data), value, args.output)
        acquired = acquire_targets(value)[0]
        try:
            forced = TargetType(str(data.get("type") or ""))
            target = Target(acquired.raw, acquired.normalized, forced)
        except ValueError:
            target = classify(acquired)
        record_case_and_watch(
            args, target.normalized, target.type, dict(data), json_path, kind="pivot"
        )
        entries.append(
            NetworkEntry(target.normalized, target.type, dict(data), None, json_path)
        )
        return {"report_json": json_path, "report_txt": txt_path}

    ai_ranker = None
    if config.ai_priority:
        from .analysis.ai_cascade import build_ai_cascade_ranker

        ai_sources = getattr(rt, "ai_sources", None)
        ai_ranker = build_ai_cascade_ranker(
            ai_sources() if callable(ai_sources) else None
        )
        print(
            "Cascata assistita IA attiva: l'IA propone pertinenza citata "
            "dei target scoperti; regole decidono inclusione/tetti/"
            "verdetto, fallback a regole se IA assente o in errore."
        )
    engine = PivotEngine(
        scanner=scanner,
        config=config,
        persist_scan=persist,
        progress=lambda message: print(message, flush=True),
        resume_reports=resume_reports,
        on_node=on_node,
        ai_ranker=ai_ranker,
    )
    result = engine.run(list(seeds))
    cache_stats = rt.cache_stats() if hasattr(rt, "cache_stats") else None
    if cache_stats:
        result["cache"] = cache_stats
    health = rt.provider_health() if hasattr(rt, "provider_health") else {}
    if health:
        result["provider_health"] = health
    # Sintesi IA dentro il budget totale: thread con deadline dura,
    # copia separata cosi' un completamento tardivo non muta il
    # risultato gia' chiuso. Oltre deadline: errore dichiarato.
    ai_block = None
    if _ai_wanted:
        import threading as _threading

        _ai_copy = dict(result)
        _ai_box: dict[str, Any] = {}

        def _run_ai() -> None:
            try:
                _ai_box["block"] = attach_ai_insights(
                    rt, args, _ai_copy,
                    reports=reports,
                    correlations=result.get("correlations", []),
                    entities=result.get("entities_discovered", []),
                    print_section=False,
                )
            except BaseException as exc:  # noqa: BLE001
                _ai_box["error"] = exc

        _ai_thread = _threading.Thread(
            target=_run_ai, daemon=True, name="osintr-ai-final"
        )
        _ai_thread.start()
        _ai_remaining = pivot_started + _budget_total - time.monotonic()
        _ai_thread.join(max(0.0, _ai_remaining))
        if _ai_thread.is_alive():
            _kind = (
                "advanced" if getattr(args, "ai_advanced", False)
                else "explain" if getattr(args, "ai_explain", False)
                else "entities" if getattr(args, "ai_entities", False)
                else "pivot_suggestion"
            )
            ai_block = {_kind: {
                "kind": _kind,
                "status": "error",
                "error": (
                    f"sintesi IA oltre il budget totale di "
                    f"{_budget_total:.0f}s: interrotta, dati a regole validi"
                ),
            }}
            result["ai_insights"] = ai_block
            print(
                f"[!] Sintesi IA oltre il budget totale "
                f"({_budget_total:.0f}s): continuo senza."
            )
        elif "error" in _ai_box:
            ai_block = {"advanced": {
                "kind": "advanced", "status": "error",
                "error": f"sintesi IA fallita ({type(_ai_box['error']).__name__}): dati a regole validi",
            }}
            result["ai_insights"] = ai_block
        else:
            ai_block = _ai_box.get("block")
            if ai_block:
                result["ai_insights"] = ai_block
                from .analysis.ai_insights import render_ai_section

                print("\n" + "=" * 60)
                print(render_ai_section(ai_block))
    result["elapsed_total_seconds"] = round(
        time.monotonic() - pivot_started, 1
    )
    if ai_block and entries:
        # Sezione AI anche nel PDF di rete (scheda del primo target).
        entries[0].data["ai_insights"] = ai_block
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = re.sub(r"[^a-zA-Z0-9._+-]", "_", str(seeds[0])) if seeds else "pivot"
    pivot_path = os.path.join(args.output, f"pivot_{safe}_{stamp}.json")
    write_json_atomic(pivot_path, result)
    # Checkpoint cancellato solo a cascata davvero completa. Con
    # nodi parziali/in errore o target saltati per budget/tetto resta
    # (scade comunque in 7 giorni): --resume riusa i completati e
    # riprova il resto invece di rifare tutto.
    _stats = result.get("stats") or {}
    _unscanned = [
        item for item in result.get("skipped") or []
        if any(
            marker in str(item.get("skip_reason") or "")
            for marker in ("budget", "tetto per tipo")
        )
    ]
    if (
        _stats.get("scanned_partial") or _stats.get("scanned_error")
        or _unscanned
    ):
        print(
            "[!] Cascata incompleta: checkpoint conservato, "
            "rilancia con --resume per riusare i target completati."
        )
    else:
        clear_pivot_checkpoint(checkpoint_path)
    print("\n" + "=" * 60)
    print("ALBERO PIVOT")
    print("=" * 60)
    print(render_pivot_tree(result))
    if result["correlations"]:
        print("\n" + "=" * 60)
        print("CORRELAZIONI")
        print("=" * 60)
        print_correlation_report(result["correlations"], len(reports))
    print(f"\nDettaglio pivot completo (JSON): {pivot_path}")
    print(f"Report individuali salvati in: {args.output}/")
    if wants_graph_exports(args, network=True):
        from .analysis.graph_model import model_from_pivot

        write_graph_exports(
            model_from_pivot(
                result,
                reports,
                case_ref=getattr(args, "case_ref", "") or "",
                analyst=args.analyst or "",
            ),
            args,
            f"rete_pivot_{safe}",
            network=True,
        )
    if getattr(args, "pdf_network", None):
        if len(entries) < 2:
            print(
                "[!] Rapporto di rete PDF non generato: servono almeno 2 target "
                "scansionati con successo nella cascata."
            )
        else:
            renderer = _load_pdf_network_renderer()
            if renderer is not None:
                pdf_path = resolve_pdf_path(args.pdf_network, "rete_pivot", args.output)
                net_case = build_network_case(
                    entries,
                    result["correlations"],
                    analyst=args.analyst or "",
                    case_ref=getattr(args, "case_ref", "") or "",
                    lang=args.pdf_lang,
                    # Provenienza cascata: solo archi tra nodi
                    # effettivamente scansionati (entries), cosi'
                    # societa'/username scoperti non risultano isolati
                    # nella mappa pur senza correlazioni.
                    provenance_edges=provenance_edges_for_targets(
                        result.get("entities_discovered", []),
                        [entry.target for entry in entries],
                    ),
                )
                render_pdf_atomic(
                    renderer.render_network_report, net_case, pdf_path, lang=args.pdf_lang
                )
                print(f"Rapporto di rete PDF: {pdf_path}")
    return result


def run_single_scan(rt: Runtime, target: Target, args: Any, do_analyze: bool) -> None:
    # La cartella di output contiene i report già raccolti: gli scanner
    # telefono/email/persona vi cercano collegamenti con i dati di registro.
    rt.prior_reports_dir = args.output
    data = scan_one(rt, target, do_analyze, args=args)
    attach_evidence_bundle(rt, args, target, data)
    attach_ai_insights(
        rt, args, data, reports={target.normalized: data}
    )
    json_path, txt_path = write_report(data, target.normalized, args.output)
    print(f"\nReport salvato:\n  {json_path}\n  {txt_path}")
    record_case_and_watch(args, target.normalized, target.type, data, json_path)
    if wants_graph_exports(args):
        from .analysis.graph_model import model_from_report

        write_graph_exports(
            model_from_report(
                data,
                case_ref=getattr(args, "case_ref", "") or "",
                analyst=getattr(args, "analyst", "") or "",
            ),
            args,
            target.normalized,
        )
    analysis_block = data.get("gemini_analysis")
    if do_analyze and isinstance(analysis_block, dict):
        analysis = analysis_block.get("analysis")
        error = analysis_block.get("error") or (
            data.get("source_status", {}).get("gemini_analysis", {}).get("error")
        )
        if analysis:
            print("\n" + "=" * 60)
            print("SINTESI AI")
            print("=" * 60)
            provider = analysis_block.get("provider")
            model = analysis_block.get("model_used")
            if provider or model:
                print(
                    f"(generata da {provider or 'sconosciuto'}"
                    + (f", modello {model}" if model else "")
                    + ")"
                )
            print(analysis)
        elif error:
            print(f"\n[!] Sintesi AI non disponibile: {error}")
    if getattr(args, "forensic_pdf", None):
        try:
            from .presentation.forensic_pdf import render_forensic_pdf
            out = resolve_pdf_path(args.forensic_pdf, target.normalized + "_forense", args.output)
            print(f"PDF forense singolo: {render_forensic_pdf(data, out, case_ref=getattr(args,'case_ref','') or '', analyst=getattr(args,'analyst','') or '')}")
        except Exception as exc:
            print(f"[!] PDF forense non generato: {exc}")
    if args.pdf:
        bundle = data.get("evidence_bundle")
        if isinstance(bundle, Mapping) and bundle.get("manifest"):
            # Riferimento bundle+hash nel PDF: il manifest entra tra i
            # file di prova hashati (mai HTML grezzo incorporato).
            args.evidence = list(getattr(args, "evidence", None) or []) + [
                str(bundle["manifest"])
            ]
        generate_forensic_pdf(
            rt, data, resolve_pdf_path(args.pdf, target.normalized, args.output), args,
            json_path=json_path,
        )


def run_network_scan(
    rt: Runtime, raw_targets: Sequence[str], pdf_path: str | None, args: Any
) -> str | None:
    """Scan several targets with their full pipeline and build one network report.

    ``pdf_path=None``: solo grafo HTML/export, nessun PDF (reportlab
    non richiesto).
    """

    renderer = _load_pdf_network_renderer() if pdf_path else None
    if pdf_path and renderer is None:
        return None
    from .analysis.correlation import find_correlations
    from .use_cases.scan_case import case_from_scan

    # Come in run_single_scan: ogni target vede i report salvati prima di
    # lui nella stessa cartella (pivot dai registri già raccolti).
    rt.prior_reports_dir = args.output
    do_analyze = not getattr(args, "no_analyze", False)
    reports: dict[str, dict[str, Any]] = {}
    entries: list[NetworkEntry] = []
    sanctions = None
    if getattr(args, "pdf_ofac", False):
        print(
            "Scarico la lista sanzioni OFAC (una sola volta per tutti i target)...",
            flush=True,
        )
        sanctions = rt.load_sanctions()
        if sanctions.source_status.get("ofac", {}).get("status") in (
            "verified",
            "stale",
        ):
            print("  fatta.")
        else:
            print(
                "[!] lista OFAC non scaricabile: controllo sanzioni sugli indirizzi saltato"
            )
            print(_ofac_reason(sanctions))
    for acquired in acquire_targets(list(raw_targets)):
        target = classify(acquired)
        print(f"\n=== {target.normalized} [{target.type}] ===")
        data = scan_one(rt, target, do_analyze, sanctions, args=args)
        attach_evidence_bundle(rt, args, target, data)
        if data.get("error"):
            print(
                f"[!] {target.normalized}: scansione fallita, escluso dal rapporto di rete "
                "(il dettaglio è nel JSON del target, se salvato)"
            )
            continue
        reports[target.normalized] = data
        json_path = None
        try:
            json_path, _ = write_report(data, target.normalized, args.output)
            print(f"  Report individuale salvato: {json_path}")
            record_case_and_watch(args, target.normalized, target.type, data, json_path)
        except Exception as exc:
            print(
                f"[!] {target.normalized}: non sono riuscito a salvare il report individuale "
                f"(controlla cartella di output e permessi).{_tech(exc)}"
            )
        case = None
        if target.type == "domain":
            try:
                case = case_from_scan(
                    data,
                    rt.forensic_case(sanctions),
                    lang=args.pdf_lang,
                    discover=not getattr(args, "pdf_no_discover", False),
                    etherscan_key=rt.api_key("ETHERSCAN_API_KEY"),
                    meta={
                        "analyst": args.analyst,
                        "redact": not args.pdf_no_redact,
                    },
                    progress=lambda m: print(f"  {m}", flush=True),
                )
                if json_path and case is not None:
                    try:
                        persist_site_findings(json_path, case["findings"])
                        print(f"  Finding live persistiti in: {json_path}")
                        # Il JSON su disco ora ha site_findings e verdetto
                        # ricalcolato: riallinea anche i dati in memoria,
                        # che alimentano correlazioni e rapporto di rete.
                        data = read_result(json_path)
                        reports[target.normalized] = data
                    except Exception as exc:
                        print(
                            f"[!] {target.normalized}: finding live non persistiti in {json_path} "
                            f"(controlla che la cartella sia scrivibile); il rapporto di rete resta valido.{_tech(exc)}"
                        )
            except Exception as exc:
                print(
                    f"[!] {target.normalized}: analisi forense del sito non riuscita; "
                    f"resta comunque nel rapporto di rete con i soli dati di scansione.{_tech(exc)}"
                )
        entries.append(
            NetworkEntry(target.normalized, target.type, data, case, json_path)
        )
    if len(reports) < 2:
        print(
            "\n[!] Rapporto di rete non generato: servono almeno 2 target scansionati con successo."
        )
        return None
    correlations = find_correlations(
        reports, min_shared=getattr(args, "min_shared", 2) or 2
    )
    ai_data: dict[str, Any] = {"targets": sorted(reports.keys()), "correlations": correlations}
    ai_block = attach_ai_insights(
        rt, args, ai_data, reports=reports, correlations=correlations
    )
    if ai_block and entries:
        entries[0].data["ai_insights"] = ai_block
    if wants_graph_exports(args, network=True):
        from .analysis.graph_model import model_from_reports

        write_graph_exports(
            model_from_reports(
                reports,
                correlations,
                case_ref=getattr(args, "case_ref", "") or "",
                analyst=args.analyst or "",
            ),
            args,
            "rete",
            network=True,
        )
    if not pdf_path or renderer is None:
        corr_json = os.path.join(
            args.output,
            f"rete_correlazioni_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
        )
        write_json_atomic(corr_json, ai_data)
        print(f"Dettaglio correlazioni (JSON): {corr_json}")
        return corr_json
    net_case = build_network_case(
        entries,
        correlations,
        analyst=args.analyst or "",
        case_ref=getattr(args, "case_ref", "") or "",
        lang=args.pdf_lang,
    )
    render_pdf_atomic(
        renderer.render_network_report, net_case, pdf_path, lang=args.pdf_lang
    )
    print(
        f"\nRapporto di rete: {pdf_path}  ({len(entries)} target, {len(net_case['shared'])} identificativi "
        "condivisi trovati)"
    )
    corr_json = os.path.splitext(pdf_path)[0] + "_correlazioni.json"
    write_json_atomic(corr_json, ai_data)
    print(f"Dettaglio correlazioni (JSON): {corr_json}")
    return pdf_path


def _load_pdf_network_renderer() -> Any | None:
    try:
        from .presentation import network_pdf

        return network_pdf
    except ImportError as exc:
        print(
            "[!] Rapporto di rete non generato: reportlab non utilizzabile.\n"
            "    Installa una versione compatibile con il tuo Python:  pip install reportlab"
            f"{_tech(exc)}"
        )
        return None


def run_check_keys(rt: Runtime) -> int:
    """Test every configured key with one real request; never print the key."""

    infra = rt.services().infrastructure
    checks = [
        ("ABUSEIPDB_API_KEY", "AbuseIPDB", infra.reputation, "8.8.8.8"),
        ("SHODAN_API_KEY", "Shodan", infra.shodan, "8.8.8.8"),
        ("NETLAS_API_KEY", "Netlas", infra.netlas, "8.8.8.8"),
        ("CENSYS_API_TOKEN", "Censys", infra.censys, "8.8.8.8"),
        ("VIRUSTOTAL_API_KEY", "VirusTotal", infra.virustotal, "8.8.8.8"),
        ("OTX_API_KEY", "AlienVault OTX", infra.otx, "8.8.8.8"),
        ("GREYNOISE_API_KEY", "GreyNoise", infra.greynoise, "8.8.8.8"),
        ("URLSCAN_API_KEY", "urlscan.io", infra.urlscan_search, "example.com"),
        ("ABUSECH_API_KEY", "abuse.ch", infra.abusech, "example.com"),
        ("SECURITYTRAILS_API_KEY", "SecurityTrails", infra.securitytrails, "example.com"),
        ("ETHERSCAN_API_KEY", "Etherscan/BscScan (BNB Chain)", infra.bscscan, "0x0000000000000000000000000000000000000000"),
        ("TRONSCAN_API_KEY", "Tronscan", infra.tronscan, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),
        ("MAPILLARY_API_KEY", "Mapillary", lambda coords: infra.mapillary(coords[0], coords[1], 500.0), (41.9028, 12.4964)),
        ("HUNTER_API_KEY", "Hunter.io", infra.hunter, "example.com"),
        ("OPENCELLID_API_KEY", "OpenCelliD", lambda _p: infra.opencellid(222, 1, 1, 1), None),
    ]
    for env, label, fn, probe in checks:
        if not rt.api_key(env):
            print(f"- {label}: chiave non impostata ({env})")
            continue
        try:
            res = fn(probe)
        except Exception as exc:  # noqa: BLE001
            print(f"- {label}: ERRORE durante la verifica ({type(exc).__name__}: {exc})")
            continue
        st = res.status
        text = st.error or st.reason or ""
        mark = {"ok": "OK", "skipped": "LIMITATA", "error": "ERRORE"}.get(st.status, st.status)
        print(f"- {label}: {mark}" + (f" - {text}" if text else ""))
    for env, label in (("INTELX_API_KEY", "IntelligenceX"), ("GOOGLE_API_KEY", "Gemini"), ("GROQ_API_KEY", "Groq"), ("OPENROUTER_API_KEY", "OpenRouter"), ("GITHUB_TOKEN", "GitHub")):
        print(f"- {label}: " + ("chiave presente (non testata qui)" if rt.api_key(env) else f"chiave non impostata ({env})"))
    return 0


def run_gemini_test(rt: Runtime, gemini: Any = None) -> int:
    """Verifica live di Gemini con un'analisi minima (nessun dato reale).

    Uso: ``osintr --gemini-test``. Richiede GOOGLE_API_KEY (vedi
    ``osintr --setup``). Con chiave presente prova un'analisi corta sul
    primo modello disponibile (gemini-3.5-flash-lite) e stampa in italiano
    modello usato, latenza in secondi ed esito; senza chiave spiega come
    inserirla, senza errori grezzi. Il parametro ``gemini`` serve solo ai
    test per iniettare una fonte finta. Restituisce 0 se la verifica
    riesce o se manca la chiave (stato segnalato, non errore del
    programma), 1 se l'analisi fallisce.
    """

    key = rt.api_key("GOOGLE_API_KEY")
    if not key:
        print(
            "Gemini: chiave Google non impostata (GOOGLE_API_KEY).\n"
            "  Inseriscila con:  osintr --setup\n"
            "  oppure con la variabile d'ambiente GOOGLE_API_KEY.\n"
            "  Senza chiave la verifica non puo' essere eseguita."
        )
        return 0
    source = gemini if gemini is not None else rt.services().gemini
    print(
        "Prova Gemini in corso (analisi minima, nessun dato reale)...",
        flush=True,
    )
    start = time.monotonic()
    result = source.analyze(
        {"verifica": "prova di funzionamento, nessun dato reale"},
        "test di funzionamento",
    )
    elapsed = time.monotonic() - start
    if result.ok:
        print(
            "Gemini: OK\n"
            f"  modello usato: {result.data.get('model_used')}\n"
            f"  latenza: {elapsed:.1f} s\n"
            "  esito: analisi ricevuta"
        )
        return 0
    print(
        "Gemini: ERRORE\n"
        f"  latenza: {elapsed:.1f} s\n"
        f"  esito: {result.status.error}"
    )
    return 1


def run_ai_test(rt: Runtime, chain: Any = None) -> int:
    """Verifica live di tutti i provider AI configurati (Gemini, Groq, OpenRouter).

    Uso: ``osintr --ai-test``. Prova ogni provider che ha una chiave con
    un'analisi minima (nessun dato reale) e stampa in italiano provider,
    modello usato, latenza in secondi ed esito; i provider senza chiave
    vengono segnalati come non impostati (non e' un errore: sono tutti
    facoltativi). Il parametro ``chain`` serve solo ai test per iniettare
    una catena finta. Restituisce 0 se almeno un provider riesce o se
    nessun provider e' configurato (stato segnalato, non errore del
    programma), 1 se tutti i provider configurati falliscono.
    """

    from .sources.ai_chain import CHAIN_ORDER, PROVIDER_LABELS

    key_env = {
        "gemini": "GOOGLE_API_KEY",
        "groq": "GROQ_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
    }
    chain = chain if chain is not None else rt.ai_sources()
    sources = dict(chain.providers)
    any_configured = False
    any_ok = False
    for name in CHAIN_ORDER:
        label = PROVIDER_LABELS.get(name, name)
        if name not in sources:
            print(f"{label}: provider non disponibile in questa build")
            continue
        if not rt.api_key(key_env[name]):
            print(
                f"{label}: chiave non impostata ({key_env[name]}).\n"
                "  Inseriscila con:  osintr --setup"
            )
            continue
        any_configured = True
        print(
            f"Prova {label} in corso (analisi minima, nessun dato reale)...",
            flush=True,
        )
        start = time.monotonic()
        result = sources[name].analyze(
            {"verifica": "prova di funzionamento, nessun dato reale"},
            "test di funzionamento",
        )
        elapsed = time.monotonic() - start
        if result.status.status == "skipped":
            # Chiave assente (o catena costruita senza): non e' un errore
            # del provider, lo si dice in chiaro e si passa oltre.
            print(
                f"{label}: chiave non impostata ({key_env[name]}).\n"
                f"  {result.status.reason or ''}"
            )
            continue
        if result.ok:
            any_ok = True
            print(
                f"{label}: OK\n"
                f"  modello usato: {result.data.get('model_used')}\n"
                f"  latenza: {elapsed:.1f} s\n"
                "  esito: analisi ricevuta"
            )
        else:
            print(
                f"{label}: ERRORE\n"
                f"  latenza: {elapsed:.1f} s\n"
                f"  esito: {result.status.error}"
            )
    if not any_configured:
        print(
            "Nessuna chiave AI impostata (Gemini, Groq o OpenRouter).\n"
            "  Inseriscine almeno una con:  osintr --setup\n"
            "  Gratis: Google AI Studio (aistudio.google.com), "
            "console.groq.com, openrouter.ai/keys."
        )
        return 0
    return 0 if any_ok else 1


def run_doctor(rt: Runtime, args: Any) -> int:
    """Controllo pre-scansione (``osintr --doctor``).

    Verifica Python/dipendenze, chiavi, rete, modelli AI e spazio disco e
    stampa per ogni voce esito (OK/AVVISO/ERRORE) e rimedio in italiano.
    Restituisce 0 se non c'e' nessun ERRORE, 1 altrimenti.
    """

    from .doctor import print_doctor_report, run_doctor_checks

    checks = run_doctor_checks(rt, output_dir=getattr(args, "output", "./osint_reports"))
    return print_doctor_report(checks)


def _main_inner(argv: Sequence[str] | None = None, runtime: Runtime | None = None) -> int:
    argv_list = list(argv) if argv is not None else None
    # Nuovi sottocomandi (Fase 1, osintr.cli_new): se il primo argomento è
    # uno di essi, il resto va al nuovo parser; il comportamento storico
    # (target posizionale) resta invariato per tutto il resto.
    first = argv_list[0] if argv_list else (sys.argv[1] if len(sys.argv) > 1 else None)
    if first in NEW_COMMANDS:
        from .cli_new import main_new

        return main_new(argv_list if argv_list is not None else sys.argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv_list)
    if getattr(args, "fast", False) and getattr(args, "full", False):
        parser.error("scegli solo uno tra --fast e --full")
    if getattr(args, "no_cache", False) and getattr(args, "refresh", False):
        parser.error("scegli solo uno tra --no-cache e --refresh")
    global _VERBOSE
    _VERBOSE = bool(getattr(args, "verbose", False))
    # Preset indagine: trasparente, flag espliciti vincono sempre.
    if getattr(args, "preset", None):
        from .presets import apply_preset_to_args, describe_preset

        flag_to_attr = {
            "--pivot": "pivot",
            "--depth": "depth",
            "--max-targets": "max_targets",
            "--budget-seconds": "budget_seconds",
            "--evidence-bundle": "evidence_bundle",
            "--html": "html",
            "--html-network": "html_network",
            "--ai-explain": "ai_explain",
            "--ai-entities": "ai_entities",
            "--ai-pivot": "ai_pivot",
            "--ai-advanced": "ai_advanced",
            "--watch-check": "watch_check",
            "--export-format": "export_format",
            "--csv-section": "csv_section",
            "--workers": "workers",
            "--no-analyze": "no_analyze",
            "--external-tools": "external_tools",
            "--external-preset": "external_preset",
        }
        tokens = argv_list if argv_list is not None else sys.argv[1:]
        explicit_keys = {
            attr
            for flag, attr in flag_to_attr.items()
            if any(token == flag or token.startswith(flag + "=") for token in tokens)
        }
        resolution = apply_preset_to_args(args, explicit_keys)
        print(f"Preset indagine: {args.preset}")
        for line in describe_preset(args.preset):
            print(f"  {line}")
        if resolution.get("overridden"):
            print(
                "  Override espliciti (vincono sul preset): "
                + ", ".join(resolution["overridden"])
            )
    config = runtime.config if runtime is not None else Config()

    if getattr(args, "demo", False):
        from .demo import run_demo

        code = run_demo()
        if wants_graph_exports(args, network=True):
            from .analysis.graph_model import model_from_demo

            write_graph_exports(model_from_demo(), args, "demo", network=True)
        return code

    if args.setup:
        config.run_setup_wizard()
        return 0

    def get_runtime() -> Runtime:
        rt = runtime or build_runtime(
            config, heartbeat=lambda m: print(m, flush=True)
        )
        rt.ai_provider = getattr(args, "ai_provider", "auto") or "auto"
        from .analysis.concurrency import clamp_workers

        rt.workers = clamp_workers(getattr(args, "workers", 4))
        rt.fast = bool(getattr(args, "fast", False)) and not bool(getattr(args, "full", False))
        rt.cache_mode = (
            "off"
            if getattr(args, "no_cache", False)
            else "refresh"
            if getattr(args, "refresh", False)
            else "on"
        )
        if hasattr(rt, "apply_cache"):
            rt.apply_cache()
        return rt

    if getattr(args, "verify_evidence", None):
        from .analysis.evidence import verify_evidence_bundle

        result = verify_evidence_bundle(
            args.verify_evidence,
            expected_manifest_sha256=getattr(args, "expected_manifest_sha256", None),
        )
        if result["ok"]:
            print(
                f"Bundle prove INTEGRO: {result['checked']} file verificati, "
                f"hash conformi al manifest ({result['bundle_dir']})"
            )
            for warning in result.get("warnings") or []:
                print(f"  ! {warning}")
            return 0
        print(f"Bundle prove NON integro ({result['bundle_dir']}):")
        for problem in result["problems"]:
            print(f"  - {problem}")
        return 1

    if getattr(args, "doctor", False):
        print("Controllo ambiente in corso (rete inclusa, qualche secondo)...", flush=True)
        return run_doctor(get_runtime(), args)

    if args.check_keys:
        return run_check_keys(get_runtime())

    if args.gemini_test:
        return run_gemini_test(get_runtime())

    if getattr(args, "ai_test", False):
        return run_ai_test(get_runtime())

    if getattr(args, "targets", None):
        if getattr(args, "pivot", False):
            started = time.monotonic()
            run_pivot(get_runtime(), list(args.targets), args)
            print(f"\nPivot completato in {time.monotonic() - started:.1f} s.")
            return 0
        if args.pdf_network:
            pdf_path: str | None = resolve_pdf_path(
                args.pdf_network, "rete", args.output
            )
        elif wants_graph_exports(args, network=True):
            # Solo grafo HTML/export: niente PDF forzato, reportlab non serve.
            pdf_path = None
        else:
            pdf_path = os.path.join(
                args.output, f"rete_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            )
        if pdf_path:
            os.makedirs(os.path.dirname(pdf_path) or ".", exist_ok=True)
        started = time.monotonic()
        print(
            f"Scansione di rete in corso: {len(args.targets)} target"
            + (f", rapporto in: {pdf_path}" if pdf_path else ", grafo HTML/export")
        )
        run_network_scan(get_runtime(), args.targets, pdf_path, args)
        print(f"\nScansione completata in {time.monotonic() - started:.1f} s.")
        return 0

    if args.report:
        generated = run_report_generation(args.report)
        if generated is None:
            return 1
        if wants_graph_exports(args, network=True):
            try:
                with open(args.report, encoding="utf-8") as handle:
                    saved_payload = json.load(handle)
            except (OSError, ValueError) as exc:
                print(f"[!] Export non generato da {args.report}.{_tech(exc)}")
                return 1
            if isinstance(saved_payload, Mapping):
                from .analysis.graph_model import detect_and_build

                stem = os.path.splitext(os.path.basename(args.report))[0]
                write_graph_exports(
                    detect_and_build(
                        saved_payload,
                        case_ref=getattr(args, "case_ref", "") or "",
                        analyst=getattr(args, "analyst", "") or "",
                    ),
                    args,
                    stem,
                    network=True,
                )
        if args.pdf:
            try:
                with open(args.report, encoding="utf-8") as handle:
                    saved = json.load(handle)
            except FileNotFoundError:
                print(f"[!] impossibile leggere {args.report}: file non trovato")
                return 1
            except ValueError:
                print(
                    f"[!] impossibile leggere {args.report}: "
                    "il file non è un JSON valido"
                )
                return 1
            except OSError as exc:
                print(
                    f"[!] impossibile leggere {args.report}: "
                    f"controlla che il file esista e sia leggibile.{_tech(exc)}"
                )
                return 1
            generate_forensic_pdf(
                get_runtime(),
                saved,
                resolve_pdf_path(
                    args.pdf, str(saved.get("target", "report")), args.output
                ),
                args,
                offline=True,
            )
        if getattr(args, "forensic_pdf", None):
            try:
                with open(args.report, encoding="utf-8") as handle:
                    saved = json.load(handle)
                from .presentation.forensic_pdf import render_forensic_pdf
                out = resolve_pdf_path(args.forensic_pdf, str(saved.get("target","report"))+"_forense", args.output)
                print(f"PDF forense singolo: {render_forensic_pdf(saved, out, case_ref=getattr(args,'case_ref','') or '', analyst=getattr(args,'analyst','') or '')}")
            except Exception as exc:
                print(f"[!] PDF forense non generato: {exc}")
                return 1
        return 0

    if not args.target and not args.correlate:
        parser.error(
            "specifica un target, oppure usa --setup / --correlate / --report da soli (vedi --help per esempi)"
        )

    do_analyze = not args.no_analyze
    if args.target:
        target = acquire_first(args.target)
        print(f"\n{'=' * 60}")
        print(f"Scansione di {target.normalized} in corso...")
        print(f"{'=' * 60}")
        rt = get_runtime()
        started = time.monotonic()
        if getattr(args, "pivot", False):
            run_pivot(rt, [target.normalized], args)
        elif args.follow_leads:
            run_follow_leads(rt, target, args, do_analyze)
        else:
            run_single_scan(rt, target, args, do_analyze)
        if args.diff:
            print("\n" + "=" * 60)
            print("MODALITA' DIFF - confronto con la scansione precedente")
            print("=" * 60)
            run_diff(target.normalized, args.output)
        print(
            f"\nScansione completata in {time.monotonic() - started:.1f} s "
            f"— report in {args.output}/"
        )

    if args.correlate:
        print("\n" + "=" * 60)
        print("MODALITA' CORRELAZIONE - analisi dell'intero archivio")
        print("=" * 60)
        run_correlation(args.output, args.min_shared, args)
    return 0


def main(argv: Sequence[str] | None = None, runtime: Runtime | None = None) -> int:
    """Punto d'ingresso: mai un traceback grezzo all'utente.

    Gli errori imprevisti vengono segnalati in italiano chiaro; i dettagli
    tecnici compaiono solo con ``--verbose``. ``SystemExit`` (``--help``,
    ``--version``, errori di argparse) passa attraverso invariato.
    """

    try:
        return _main_inner(argv, runtime)
    except KeyboardInterrupt:
        print("\nInterrotto dall'utente.")
        return 130
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except Exception:
            pass
        return 0
    except SystemExit:
        raise
    except Exception:
        verbose = "--verbose" in (
            list(argv) if argv is not None else sys.argv[1:]
        )
        print(
            "[!] Si è verificato un errore imprevisto durante l'operazione.",
            file=sys.stderr,
        )
        print(
            "    Rilancia con --verbose per vedere i dettagli tecnici, "
            "oppure lancia osintr --doctor per controllare l'ambiente.",
            file=sys.stderr,
        )
        if verbose:
            import traceback

            traceback.print_exc()
        return 1


# ---------------------------------------------------------------------------
# ``osintr_ext`` compatible subcommands: case / addr / report / selftest
# ---------------------------------------------------------------------------


def _blocklists(rt: Runtime, args: Any) -> Any:
    wants_ofac = getattr(args, "ofac", False)
    files = list(getattr(args, "blocklist", None) or [])
    if not wants_ofac and not files:
        return None
    cache = (
        rt.load_sanctions(getattr(args, "cache_dir", ".osintr_cache"))
        if wants_ofac
        else None
    )
    if cache is None:
        from .sources.sanctions import SanctionsCache

        cache = SanctionsCache()
        for path in files:
            cache.load_file(path)
        return cache
    for path in files:
        cache.load_file(path)
    status = cache.source_status.get("ofac", {}).get("status", "unavailable")
    if status not in ("verified", "stale"):
        status_it = {
            "unavailable": "non disponibile",
            "stale": "non aggiornata",
            "error": "in errore",
        }.get(status, "non disponibile")
        print(
            f"! lista OFAC {status_it}: nessun esito sanzioni prodotto",
            file=sys.stderr,
        )
    return cache


def _print_findings(case: dict[str, Any], lang: str) -> None:
    from .domain.findings import SEV_ORDER
    from .presentation.findings_text import render_finding
    from .use_cases.forensic_case import all_findings

    findings = sorted(all_findings(case), key=lambda f: (-SEV_ORDER[f.severity], f.id))
    level = case["assessment"]
    print(f"\nValutazione: {level['level'].upper()}  (punteggio {level['score']})")
    for finding in findings:
        title, _ = render_finding(finding, lang)
        print(f"  [{finding.severity:<8}] {finding.id}  {title}")


def cmd_case(args: Any, rt: Runtime) -> int:
    if not (args.url or args.address or args.tx or args.company or args.vat):
        print(
            "Serve almeno uno tra --url, --address, --tx, --company, --vat",
            file=sys.stderr,
        )
        return 2
    meta = {
        "analyst": args.analyst,
        "case_ref": args.case_ref,
        "reporter_country": args.reporter_country,
        "redact": not args.no_redact,
        "report_version": "1.0",
    }
    meta = {k: v for k, v in meta.items() if v not in (None, "")}
    builder = rt.forensic_case(_blocklists(rt, args))
    builder.max_addresses = args.max_addresses
    document = builder.build(
        url=args.url,
        addresses=tuple(args.address or ()),
        tx=args.tx,
        tx_chain=args.tx_chain,
        company=args.company,
        country=args.country,
        vat=args.vat,
        incorporated=args.incorporated,
        evidence=tuple(args.evidence or ()),
        meta=meta,
        lang=args.lang,
        etherscan_key=args.etherscan_key or rt.api_key("ETHERSCAN_API_KEY"),
        save_dir=args.save_dir,
        discover=not args.no_discover,
        progress=lambda m: print(f"  {m}", flush=True),
    )
    case = document.to_dict()
    out_json = args.json or f"caso_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.json"
    try:
        write_json_atomic(out_json, case)
    except OSError as exc:
        print(
            f"Impossibile salvare il caso JSON {out_json}: "
            f"controlla cartella e spazio disco.{_tech(exc)}",
            file=sys.stderr,
        )
        return 4
    print(f"Caso salvato: {out_json}")
    site = case.get("site") or {}
    items = (site.get("endpoints") or []) + (site.get("pages") or [])
    if items:
        print(
            f"\nEndpoint/pagine esaminati: {len(items)}  (scartati per le regole di sicurezza: "
            f"{site.get('endpoints_skipped', 0)})"
        )
        for item in items:
            flag = " [richiede login]" if item.get("auth_required") else ""
            cats = (
                f"  -> {', '.join(item['categories'])}"
                if item.get("categories")
                else ""
            )
            addrs = (
                f"  indirizzi: {', '.join(item['addresses'])}"
                if item.get("addresses")
                else ""
            )
            print(f"  [{item.get('status', '-')}] {item['url']}{flag}{cats}{addrs}")
    _print_findings(case, args.lang)
    if args.pdf:
        renderer = _load_pdf_renderer()
        if renderer is None:
            return 3
        try:
            render_pdf_atomic(
                renderer.render,
                case,
                args.pdf,
                lang=args.lang,
                redact=not args.no_redact,
            )
        except Exception as exc:
            print(
                f"Rapporto PDF non generato: riprova più tardi.{_tech(exc)}",
                file=sys.stderr,
            )
            return 3
        print(f"\nRapporto PDF: {args.pdf}")
    return 0


def cmd_addr(args: Any, rt: Runtime) -> int:
    from .analysis.addresses import classify_address
    from .analysis.chains import interpret_snapshot, list_findings
    from .presentation.findings_text import render_finding

    sanctions = _blocklists(rt, args)
    blockchain = rt.forensic_case(sanctions).blockchain
    rc = 0
    for address in args.addresses:
        family = classify_address(address)
        if not family:
            print(
                f"{address}: formato non riconosciuto (EVM, BTC, LTC, DOGE, TRON, Solana)"
            )
            rc = 1
            continue
        results = blockchain.snapshot(family, address) if blockchain else []
        print(f"\n{address}  [{family}]")
        findings = []
        snaps = [
            r.data for r in results if r.data is not None and r.status.status == "ok"
        ]
        failures = [r for r in results if r.status.status == "error"]
        if not snaps and not failures:
            print("  nessun dato (indirizzo inattivo)")
        for failure in failures:
            print(
                f"  ! fonte non raggiungibile ({failure.source_id}): {failure.status.error}"
            )
            rc = rc or 1
        for snap in snaps:
            bal = (
                ", ".join(
                    f"{v:,.2f} {k}" for k, v in (snap.get("tokens") or {}).items() if v
                )
                or "0 token"
            )
            extra = (
                f"nonce {snap['nonce']}"
                if "nonce" in snap
                else f"tx {snap.get('tx_count', snap.get('tx_sampled', '?'))}"
            )
            print(
                f"  {snap['chain']:<9} {snap['type']:<14} {extra:<12} "
                f"{snap.get('native', snap.get('balance', 0)):.4f} {snap.get('native_symbol', '')}  {bal}"
            )
            findings += interpret_snapshot(
                address, snap, f"Snapshot {snap['chain'].upper()}"
            )
        if sanctions is not None:
            matches = sanctions.match(address)
            findings += list_findings(address, matches, "Blocklist")
            if matches:
                print(f"  ! presente in: {', '.join(matches)}")
        for finding in findings:
            title, detail = render_finding(finding, args.lang)
            print(f"  [{finding.severity}] {title}: {detail}")
    return rc


def cmd_report(args: Any, rt: Runtime) -> int:
    try:
        with open(args.case_json, encoding="utf-8") as handle:
            case = json.load(handle)
        if not isinstance(case, dict):
            raise ValueError("il caso JSON deve contenere un oggetto")
    except FileNotFoundError:
        print(
            f"Impossibile leggere il caso JSON {args.case_json}: file non trovato",
            file=sys.stderr,
        )
        return 4
    except ValueError:
        print(
            f"Impossibile leggere il caso JSON {args.case_json}: "
            "il file non è un JSON valido",
            file=sys.stderr,
        )
        return 4
    except OSError as exc:
        print(
            f"Impossibile leggere il caso JSON {args.case_json}: "
            f"controlla che il file esista e sia leggibile.{_tech(exc)}",
            file=sys.stderr,
        )
        return 4
    renderer = _load_pdf_renderer()
    if renderer is None:
        return 3
    out = args.pdf or os.path.splitext(args.case_json)[0] + ".pdf"
    try:
        render_pdf_atomic(
            renderer.render, case, out, lang=args.lang, redact=not args.no_redact
        )
    except Exception as exc:
        print(
            f"Rapporto PDF non generato: riprova più tardi.{_tech(exc)}",
            file=sys.stderr,
        )
        return 3
    print(f"Rapporto PDF: {out}")
    return 0


def cmd_selftest(args: Any, rt: Runtime) -> int:
    from .testing.demo import build_demo_case

    renderer = _load_pdf_renderer()
    if renderer is None:
        return 3
    case = build_demo_case(lang=args.lang)
    out = args.pdf or "esempio_rapporto.pdf"
    render_pdf_atomic(renderer.render, case, out, lang=args.lang, redact=True)
    if args.json:
        write_json_atomic(args.json, case)
    print(f"Rapporto di esempio (dati sintetici): {out}")
    return 0


def build_ext_parser() -> argparse.ArgumentParser:
    from .sources.blockchain import EVM_CHAINS

    ap = argparse.ArgumentParser(
        prog="osintr_ext",
        description=f"osintr {VERSION}: analisi passiva di siti, indirizzi crypto e società, "
        "con rapporto PDF tecnico-forense.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--lang", choices=["it", "en"], default="it")
        p.add_argument(
            "--delay",
            type=float,
            default=0.4,
            help="pausa minima tra richieste allo stesso host (s)",
        )
        p.add_argument(
            "--ofac",
            action="store_true",
            help="scarica/usa la lista OFAC SDN per gli indirizzi",
        )
        p.add_argument(
            "--blocklist",
            action="append",
            metavar="FILE",
            help="file con indirizzi segnalati (uno per riga)",
        )
        p.add_argument("--cache-dir", default=".osintr_cache")

    c = sub.add_parser(
        "case", help="costruisce un caso completo e (opz.) il rapporto PDF"
    )
    common(c)
    c.add_argument("--url", help="sito da analizzare (analisi statica passiva)")
    c.add_argument(
        "--address",
        action="append",
        help="indirizzo crypto da controllare (ripetibile)",
    )
    c.add_argument("--tx", help="hash della transazione EVM del prelievo/versamento")
    c.add_argument("--tx-chain", default="bsc", choices=sorted(EVM_CHAINS))
    c.add_argument("--company", help="ragione sociale dichiarata")
    c.add_argument(
        "--country", help="paese della società (ISO 3166-1 alpha-2, es. PT, BR, US)"
    )
    c.add_argument("--vat", help="partita IVA / NIF / CNPJ / numero di registrazione")
    c.add_argument(
        "--incorporated",
        help="data di costituzione dal registro ufficiale (YYYY-MM-DD)",
    )
    c.add_argument(
        "--evidence",
        action="append",
        metavar="FILE",
        help="file di prova da hashare (SHA-256)",
    )
    c.add_argument(
        "--etherscan-key",
        help="chiave API Etherscan v2 per tracciare i passaggi successivi",
    )
    c.add_argument("--save-dir", help="cartella dove salvare HTML/JS acquisiti")
    c.add_argument("--max-addresses", type=int, default=8)
    c.add_argument(
        "--no-discover",
        action="store_true",
        help="non leggere gli endpoint e le pagine citati dal sito (meno richieste, ma meno indirizzi trovati)",
    )
    c.add_argument("--analyst")
    c.add_argument("--case-ref")
    c.add_argument(
        "--reporter-country",
        help="paese di chi segnala (per autorità competenti), es. IT",
    )
    c.add_argument(
        "--no-redact",
        action="store_true",
        help="NON abbreviare indirizzi/TxID nel PDF (uso riservato)",
    )
    c.add_argument("--json", help="file JSON di output del caso")
    c.add_argument("--pdf", help="file PDF del rapporto")
    c.set_defaults(fn=cmd_case)

    a = sub.add_parser("addr", help="controllo rapido di uno o più indirizzi crypto")
    common(a)
    a.add_argument("addresses", nargs="+")
    a.set_defaults(fn=cmd_addr)

    r = sub.add_parser(
        "report", help="rigenera il PDF da un caso JSON (anche modificato a mano)"
    )
    r.add_argument("case_json")
    r.add_argument("--pdf")
    r.add_argument("--lang", choices=["it", "en"])
    r.add_argument("--no-redact", action="store_true")
    r.set_defaults(fn=cmd_report)

    t = sub.add_parser(
        "selftest", help="genera un rapporto di esempio con dati sintetici (offline)"
    )
    t.add_argument("--pdf")
    t.add_argument("--json")
    t.add_argument("--lang", choices=["it", "en"], default="it")
    t.set_defaults(fn=cmd_selftest)
    return ap


def main_ext(argv: Sequence[str] | None = None, runtime: Runtime | None = None) -> int:
    args = build_ext_parser().parse_args(list(argv) if argv is not None else None)
    if args.cmd == "report" and args.lang is None:
        args.lang = "it"
    rt = runtime or build_runtime(Config(), delay=getattr(args, "delay", 0.4))
    code: int = args.fn(args, rt)
    return code
