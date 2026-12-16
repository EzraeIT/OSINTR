"""Motore di verdetto per un singolo target scansionato.

Per ogni report produce un giudizio — ``PULITO`` / ``DA VERIFICARE`` /
``SOSPETTO`` / ``ALTO RISCHIO`` — con un punteggio numerico di rischio
(0-100) e ragioni in chiaro che citano le evidenze raccolte
("sospetto perche': ...", "dati insufficienti perche': ...").

REGOLE DI PUNTEGGIO (la versione autoritativa e' in ``VERDICT_RULES.md``)
------------------------------------------------------------------------
Il verdetto si basa SOLO su cio' che e' presente nel report: finding
(severita' x confidenza), esiti strutturati delle fonti (VirusTotal, OTX,
AbuseIPDB, GreyNoise, urlscan, breach, dark web, registro societario,
controllo OFAC), errori/skip delle fonti e copertura. La sintesi AI
(``gemini_analysis``) NON viene mai usata: e' un testo generato, non
un'evidenza.

* Segnali di rischio (punti positivi, somma limitata a 100):
  OFAC +60 | VirusTotal malevolo +40, sospetto +15 | OTX in pulse +25
  (+35 con >= 3 pulse) | AbuseIPDB >= 75 +35, >= 50 +25, >= 25 +12 (ridotto su IP CDN/hosting condiviso) |
  GreyNoise malevolo +30, sospetto +12 | urlscan malevolo +35 |
  email in breach +15 (XposedOrNot/LeakCheck, una sola volta) |
  Hudson Rock log infostealer +20 (dominio con dipendenti infetti
  +10) | ICIJ Offshore Leaks match forte +15 (omonimia possibile) |
  riscontri IntelligenceX calibrati per numero/tipo (1 dataset WHOIS/DNS +2, cap +20) | typosquat registrati
  +8 (>= 10) / +4 (2-9) / +2 (1 sola variante) | dominio email a 1 carattere da un provider
  noto +15 | finding: punti fissi per codice noto (tabella
  ``_FINDING_CODE_POINTS``: ENT_NO_ENTITY 25, WEB_LEGAL_MISSING 25,
  WEB_COOKIES 3, ...; contributo finding max 50), codici non in tabella
  con severita' x confidenza (critical +40/+25, high +25/+15, medium
  +8, low +3, info 0) | societa' con situazione BAIXADA/INAPTA/SUSPENSA
  +25 | IP risolto non globalmente instradabile +10.
* Gruppi/cap anti-doppio-conteggio (v0.16.0): opacita' legale
  (ENT_NO_ENTITY/pagine legali) cap 25; gruppo regolatorio crypto
  (arbitraggio/area clienti/promesse + assenza CASP) cap 30:
  stessa condotta, non prove indipendenti; finding INF_TYPO_*/
  INF_DARKWEB_HITS/INF_ABUSE_IP contano 0 se il segnale strutturato
  equivalente e' conteggiato; occorrenze ripetute dello stesso
  segnale contano una volta. DOM_YOUNG peso fisso prudente 5.
  ``score_breakdown.finding_contributions`` elenca segnale per
  segnale code/raw_points/counted_points/group/
  duplicate_or_cap_reason; somma counted == punti_rischio.
* Coerenza: il verdetto viene ricalcolato quando i finding di sito
  vengono persistiti (``persist_site_findings``), a ogni scrittura del
  report (``write_report``) e a ogni rendering (Markdown, PDF di rete):
  il verdetto mostrato riflette sempre i dati del file, mai un calcolo
  precedente all'arrivo dei finding di sito. Se i finding di sito
  mancano (dominio con sito non raggiunto o analisi non eseguita), il
  verdetto lo segnala come copertura insufficiente, non come assenza
  di rischio.
* Segnali di fiducia (punti negativi): VirusTotal pulito -10, urlscan
  pulito -8, AbuseIPDB 0 -5, GreyNoise benign/RIOT -5, OTX senza pulse
  -5, breach assente -5, holehe con servizi trovati -3, telefono
  validato -5, WHOIS presente -3, societa' ATIVA -10, OFAC verificato
  senza corrispondenze -5.
* Soglie: punteggio >= 60 -> ALTO RISCHIO; >= 30 -> SOSPETTO;
  sotto 30 -> PULITO solo se nessun segnale di rischio e' emerso,
  almeno 2 controlli decisivi sono puliti e almeno meta' delle fonti
  ha risposto, altrimenti DA VERIFICARE. Un target persona non e'
  mai PULITO: un nominativo da solo non attribuisce un'identita'
  (possibile omonimia).
* Dati insufficienti: se nessun controllo decisivo ha restituito un
  esito pulito e il punteggio e' basso, il verdetto e' DA VERIFICARE
  con le ragioni dell'incertezza. Il motore non inventa mai dati per
  far tornare il giudizio: un'assenza di segnale non e' un segnale
  di pulizia.

AMBIENTE DI LAVORO (DNS non affidabile)
---------------------------------------
Il DNS dell'ambiente di lavoro risolve ogni host in ``198.18.0.0/15``
(CGNAT del proxy di egresso): un IP in questo intervallo e le
risoluzioni DNS che lo usano NON sono evidenze sul target reale.
Il motore li tratta come dato non affidabile (motivo di incertezza,
mai punti di rischio) e la verifica va rifatta sul dispositivo
dell'utente. Vedi ``_UNTRUSTED_RESOLUTION_RANGES``.
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from typing import Any, Mapping

VERDICT_CLEAN = "PULITO"
VERDICT_VERIFY = "DA VERIFICARE"
VERDICT_SUSPECT = "SOSPETTO"
VERDICT_HIGH = "ALTO RISCHIO"

THRESHOLD_SUSPECT = 30
THRESHOLD_HIGH = 60
MIN_CLEAN_CHECKS_FOR_CLEAN = 2
MIN_COVERAGE_PCT_FOR_CLEAN = 0.5
MAX_TRUST_OFFSET = 10  # fiducia pulita non cancella prove concrete
MAX_FINDING_POINTS = 50  # cap totale finding (contributi deboli tagliati per primi)
LEGAL_OPACITY_CAP = 25  # ENT_NO_ENTITY/pagine legali: stessa opacita'
PLUGIN_FINDING_CAP = 15  # output plugin non verificato: mai da solo SOSPETTO forte
# Gruppo regolatorio crypto (v0.16.0): arbitraggio/area clienti/promesse
# sul sito e assenza CASP sono facce della STESSA condotta (offerta di
# servizi crypto ai clienti senza autorizzazione accertata), non prove
# indipendenti da sommare per intero. Cap 30: da solo questo gruppo non
# porta ad ALTO RISCHIO; serve un provvedimento (NCASP +40, fuori cap)
# o altra prova concreta. Da archivio stesso cap: finding e CASP
# sono gia' ridotti per eta' dello snapshot.
REGULATORY_CRYPTO_CAP = 30
REGULATORY_CRYPTO_ARCHIVED_CAP = 30

# Intervalli in cui una risoluzione DNS non dice nulla sul target reale
# (ambiente di lavoro: il proxy di egresso risolve ogni host qui dentro).
_UNTRUSTED_RESOLUTION_RANGES = (
    ipaddress.ip_network("198.18.0.0/15"),  # CGNAT/benchmarking, DNS del proxy
)

# Provider di posta noti: un dominio a distanza 1 da uno di questi e'
# un possibile typosquatting (euristica documentata, non una prova).
_KNOWN_MAIL_PROVIDERS = (
    "gmail",
    "yahoo",
    "hotmail",
    "outlook",
    "live",
    "msn",
    "icloud",
    "protonmail",
    "proton",
    "aol",
    "yandex",
    "gmx",
    "zoho",
    "tutanota",
    "mail",
    "inbox",
)

# Fonti il cui esito decide se il target e' giudicabile, per tipo.
DECISIVE_SOURCES: dict[str, tuple[str, ...]] = {
    "domain": ("virustotal", "urlscan_search", "abuseipdb", "otx", "greynoise", "whois", "abusech"),
    "email": ("holehe", "socialscan", "breaches", "gravatar"),
    "phone": ("phone_analysis",),
    # Persona/societa': senza web_search (e, per la societa', la ricerca
    # nome nei registri brasiliani) non c'e' copertura decisiva: il
    # flag coverage_insufficient deve dirlo, non restare false con
    # decisive_ok vuota. brazil_name_search puo' essere
    # ok/degraded/error/skipped (o assente in report vecchi).
    "person": ("web_search",),
    "company_name": ("web_search", "brazil_name_search"),
    "username": ("holehe", "socialscan", "sherlock", "maigret"),
    "cnpj": ("brasilapi_cnpj", "company_registry"),
    "piva": ("company_registry",),
    "nif_pt": ("portugal_registry",),
    "wallet_tron": ("ofac", "sanctions_screening"),
    "wallet_blockchain": ("ofac", "sanctions_screening"),
}

# Fonti saltate da --fast che possono produrre finding decisivi
# (segreti JS, esposizioni, pagine legali/contatti/societa', superficie).
# Se mancano, la copertura e' insufficiente e PULITO e' vietato.
DECISIVE_FINDING_SOURCES: dict[str, tuple[str, ...]] = {
    "domain": (
        "additional_pages",
        "discovered_company_analysis",
        "discovered_contacts_analysis",
        "discovered_crypto_analysis",
        "domain_surface",
        "exposures",
        "historical_urls",
        "js_analysis",
    ),
}

_INACTIVE_REGISTRY = {"baixada", "inapta", "suspensa", "cancelada", "inapt", "closed"}

_FINDING_POINTS = {"critical": 40, "high": 25, "medium": 8, "low": 3, "info": 0}
_CONF_FACTOR = {
    "high": 1.0,
    "medium-high": 0.8,
    "medium": 0.6,
    "low": 0.3,
    "weak": 0.3,
}

# Punti fissi per codice di finding noto (finding di sito e forensi).
# I valori sono quelli che darebbe severita' x confidenza per la
# severita'/confidenza standard con cui il codice viene creato: la
# tabella li rende espliciti e verificabili (vedi VERDICT_RULES.md).
# ENT_NO_ENTITY pesa 25: e' il segnale di opacita' societaria piu'
# forte tra quelli di sito. I codici con severita' variabile alla
# creazione (ECO_HIGH_RETURN, WEB_CORS, INF_ABUSE_IP) NON sono in
# tabella: per loro vale severita' x confidenza (fallback generico).
_FINDING_CODE_POINTS: dict[str, int] = {
    # Codice JS del sito (analisi statica).
    "CODE_RANDOM_UPLOADED": 40,
    "CODE_RANDOM_DATA": 15,
    "CODE_FEED_POLLING": 5,
    # Economia del sito.
    "ECO_INCONSISTENT": 15,
    "ECO_GUARANTEED": 25,
    "ECO_REFERRAL": 5,
    "ECO_PRESSURE": 2,
    # Entita' / societa' dichiarata dal sito.
    "ENT_NO_ENTITY": 25,
    "ENT_DOMAIN_BEFORE_INCORP": 6,
    # Dominio giovane: contesto debole (molti siti legittimi sono
    # nuovi), peso fisso prudente invece del generico medium/high 8.
    "DOM_YOUNG": 5,
    "ENT_LEI_NOT_FOUND": 0,
    # Pagine e header web.
    "WEB_LEGAL_MISSING": 25,
    "WEB_LEGAL_THIN": 25,
    "WEB_OLD_SERVER": 6,
    "WEB_HEADERS_MISSING": 3,
    "WEB_COOKIES": 3,
    # Red flag di contenuto (homepage): singoli deboli, la
    # combinazione arbitraggio+area clienti+noindex pesa 28 e si
    # somma all'eventuale assenza CASP (+20 strutturato): la fiducia
    # da threat intel pulita non deve cancellare la combinazione.
    "WEB_NOINDEX": 8,
    "WEB_CLIENT_AREA": 5,
    "WEB_CRYPTO_ARBITRAGE": 15,
    "WEB_RETURN_PROMISE": 20,
    # Stesse red flag da homepage ARCHIVIATA: base ridotta e ulteriore
    # fattore eta' in _finding_points (snapshot vecchio pesa meno).
    "ARCHIVED_WEB_NOINDEX": 8,
    "ARCHIVED_WEB_CLIENT_AREA": 5,
    "ARCHIVED_WEB_CRYPTO_ARBITRAGE": 15,
    "ARCHIVED_WEB_RETURN_PROMISE": 20,
    # Segreto non pubblicabile nel JS pubblico: negligenza grave,
    # riportato solo redatto. Percorsi sensibili storici: segnale
    # debole, un URL storico da solo non e' rischio.
    "WEB_SECRET_EXPOSED": 20,
    "WEB_HISTORICAL_SENSITIVE": 5,
    # Esposizioni mirate (0.10.0): .env/.git pubblici sono prova di
    # negligenza grave; admin da solo e' debole (molti siti legittimi).
    "WEB_ENV_EXPOSED": 25,
    "WEB_GIT_EXPOSED": 25,
    "WEB_BACKUP_EXPOSED": 20,
    "WEB_PHPINFO_EXPOSED": 15,
    "WEB_DIR_LISTING": 15,
    "WEB_TAKEOVER_RISK": 20,
    "WEB_PUBLIC_BUCKET": 20,
    "WEB_DS_STORE": 8,
    "WEB_SERVER_STATUS": 8,
    "WEB_ADMIN_PANEL": 3,
    # Forensics email/documenti (0.11.0): spoofing forte e macro+link
    # esterni sono segnali pesanti ma da soli non provano un falso.
    "EMAIL_SPOOFING_STRONG": 25,
    "EMAIL_AUTH_FAIL": 15,
    "EMAIL_AUTH_WEAK": 3,
    "EMAIL_DISPOSABLE": 8,
    "EMAIL_EXECUTABLE_ATTACHMENT": 20,
    "DOC_MACRO_EXTERNAL_LINKS": 25,
    "DOC_PDF_JAVASCRIPT": 20,
    "DOC_DATE_INCONSISTENT": 8,
    "DOC_EXTERNAL_FIELDS": 20,
    "DOC_FORMAT_MISMATCH": 8,
    "DOC_DATE_FUTURE": 3,
    "DOC_TOO_LARGE": 0,
    "DOC_MANY_PARTS": 0,
    # Indirizzi e geocodifica.
    "GEO_ADDRESS_NOT_FOUND": 2,
    "GEO_COUNTRY_MISMATCH": 5,
    "GEO_ADDRESS_VAGUE": 2,
    # Evidenze infrastrutturali (INF_* da scan_case.scan_findings).
    "INF_NO_WAYBACK": 2,
    "INF_SUBDOMAINS": 0,
    "INF_TYPO_REGISTERED": 1,
    "INF_TYPO_SAME_IP": 5,
    "INF_RELATED_DOMAINS": 1,
    "INF_EXPOSED_PORTS": 2,
    "INF_KNOWN_CVES": 1,
    "INF_BREACHED_EMAIL": 0,
    "INF_DARKWEB_HITS": 1,
    "INF_SANCTIONS_NAME": 8,
    "ENT_SANCTION_MATCH": 8,
    # Flussi on-chain (forensic_case).
    "ONC_PASSTHROUGH_FLOW": 40,
    "ONC_ADDR_FOUND": 0,
    "ONC_ADDR_FROM_ENDPOINT": 0,
    # Crypto euristico (0.13.0): controparte sanzionata e' prova forte
    # di esposizione (non di identita'); mixer solo da label pubblica/
    # locale documentata; pattern di flusso prudenti, mai attribuzione.
    "CRYPTO_SANCTIONED_COUNTERPARTY": 40,
    "CRYPTO_MIXER_EXPOSURE": 25,
    "CRYPTO_RAPID_PASSTHROUGH": 10,
    "CRYPTO_PEEL_CHAIN": 8,
    "CRYPTO_ROUND_AMOUNTS": 3,
    # Tool esterni opt-in (0.13.0): finding importati con fonte tool;
    # pesi prudenti, un template nuclei non e' una prova da solo.
    "EXT_VULN_CRITICAL": 30,
    "EXT_VULN_HIGH": 20,
    "EXT_VULN_MEDIUM": 8,
    "EXT_SECRET_FOUND": 20,
    "EXT_WPSCAN_VULN": 15,
    "EXT_OPEN_RISKY_PORT": 5,
}

# Etichette italiane brevi per le ragioni del verdetto.
_FINDING_LABELS: dict[str, str] = {
    "CODE_RANDOM_UPLOADED": "dati casuali caricati dal codice JS del sito",
    "CODE_RANDOM_DATA": "dati casuali nel codice JS del sito",
    "CODE_FEED_POLLING": "polling di feed nel codice JS del sito",
    "ECO_HIGH_RETURN": "rendimenti promessi insolitamente alti",
    "ECO_INCONSISTENT": "rendimenti incoerenti tra loro",
    "ECO_GUARANTEED": "guadagni garantiti promessi",
    "ECO_REFERRAL": "programma di referral",
    "ECO_PRESSURE": "pressioni o urgenza sul sito",
    "ENT_NO_ENTITY": "nessun soggetto giuridico dichiarato sul sito",
    "ENT_DOMAIN_BEFORE_INCORP": "dominio registrato prima della costituzione della societa'",
    "ENT_LEI_NOT_FOUND": "nessun record LEI",
    "DOM_YOUNG": "dominio registrato di recente",
    "ENT_VAT_INVALID": "partita IVA dichiarata non valida/non riscontrata",
    "WEB_LEGAL_MISSING": "pagine legali assenti",
    "WEB_LEGAL_THIN": "pagine legali troppo brevi",
    "WEB_OLD_SERVER": "versione del server obsoleta",
    "WEB_HEADERS_MISSING": "header di sicurezza mancanti",
    "WEB_CORS": "CORS permissivo",
    "WEB_COOKIES": "cookie con attributi di sicurezza mancanti",
    "WEB_NOINDEX": "sito nascosto ai motori di ricerca (noindex)",
    "WEB_CLIENT_AREA": "area clienti/piattaforma dichiarata sul sito",
    "WEB_CRYPTO_ARBITRAGE": "arbitraggio crypto promosso sul sito",
    "WEB_RETURN_PROMISE": "rendimenti garantiti promessi sul sito",
    "ARCHIVED_WEB_NOINDEX": "noindex nella homepage archiviata (non prova il sito attuale)",
    "ARCHIVED_WEB_CLIENT_AREA": "area clienti nella homepage archiviata (non prova il sito attuale)",
    "ARCHIVED_WEB_CRYPTO_ARBITRAGE": "arbitraggio crypto nella homepage archiviata (non prova il sito attuale)",
    "ARCHIVED_WEB_RETURN_PROMISE": "rendimenti garantiti nella homepage archiviata (non prova il sito attuale)",
    "WEB_SECRET_EXPOSED": "segreto esposto nel codice JS pubblico (redatto)",
    "WEB_HISTORICAL_SENSITIVE": "percorsi sensibili negli URL storici",
    "WEB_ENV_EXPOSED": "file .env pubblico (contenuto non scaricato)",
    "WEB_GIT_EXPOSED": "repository .git pubblico",
    "WEB_BACKUP_EXPOSED": "backup/config pubblico",
    "WEB_PHPINFO_EXPOSED": "phpinfo pubblico",
    "WEB_DIR_LISTING": "elenco directory pubblico",
    "WEB_TAKEOVER_RISK": "sottodominio con rischio takeover",
    "WEB_PUBLIC_BUCKET": "bucket cloud con listing pubblico",
    "WEB_DS_STORE": "file .DS_Store pubblico",
    "WEB_SERVER_STATUS": "server-status pubblico",
    "WEB_ADMIN_PANEL": "pannello admin raggiungibile",
    "EMAIL_SPOOFING_STRONG": "spoofing email probabile (auth fallita + mittente disallineato)",
    "EMAIL_AUTH_FAIL": "autenticazione email fallita (SPF/DKIM/DMARC)",
    "EMAIL_AUTH_WEAK": "autenticazione email del dominio debole/assente (SPF/DMARC)",
    "EMAIL_DISPOSABLE": "dominio email temporaneo noto",
    "EMAIL_EXECUTABLE_ATTACHMENT": "allegato email eseguibile",
    "DOC_MACRO_EXTERNAL_LINKS": "documento con macro e link esterni",
    "DOC_PDF_JAVASCRIPT": "JavaScript incorporato nel PDF",
    "DOC_DATE_INCONSISTENT": "date documento incoerenti (modifica prima della creazione)",
    "DOC_EXTERNAL_FIELDS": "campi esterni/DDE nel documento (mai eseguiti)",
    "DOC_FORMAT_MISMATCH": "estensione diversa dal contenuto reale del file",
    "DOC_DATE_FUTURE": "data documento nel futuro (metadati da corroborare)",
    "DOC_TOO_LARGE": "documento oltre il limite di analisi metadati",
    "DOC_MANY_PARTS": "archivio documento con moltissime parti",
    "GEO_ADDRESS_NOT_FOUND": "indirizzo dichiarato non geocodificabile",
    "GEO_COUNTRY_MISMATCH": "indirizzo in un paese diverso da quello atteso",
    "GEO_ADDRESS_VAGUE": "indirizzo risolto solo a livello generico",
    "INF_NO_WAYBACK": "nessuno snapshot su Wayback Machine",
    "INF_SUBDOMAINS": "sottodomini da Certificate Transparency",
    "INF_TYPO_REGISTERED": "varianti simili registrate",
    "INF_TYPO_SAME_IP": "varianti simili sullo stesso IP del target",
    "INF_RELATED_DOMAINS": "domini co-ospitati sullo stesso IP",
    "INF_ABUSE_IP": "IP segnalato ad AbuseIPDB",
    "INF_EXPOSED_PORTS": "porte rischiose esposte",
    "INF_KNOWN_CVES": "CVE note per il software rilevato",
    "INF_BREACHED_EMAIL": "email in violazioni di dati",
    "INF_DARKWEB_HITS": "riscontri nel dark web / leak",
    "INF_SANCTIONS_NAME": "possibile corrispondenza in liste sanzioni",
    "ONC_PASSTHROUGH_FLOW": "flusso pass-through on-chain",
    "ONC_ADDR_FOUND": "indirizzi crypto citati sul sito",
    "ONC_ADDR_FROM_ENDPOINT": "indirizzi crypto da endpoint del sito",
    "CRYPTO_SANCTIONED_COUNTERPARTY": "controparte wallet in lista sanzioni",
    "CRYPTO_MIXER_EXPOSURE": "esposizione wallet a mixer (label documentata)",
    "CRYPTO_RAPID_PASSTHROUGH": "passaggio rapido di fondi nel wallet",
    "CRYPTO_PEEL_CHAIN": "possibile peel chain nel wallet",
    "CRYPTO_ROUND_AMOUNTS": "importi tondi ripetuti nel wallet",
    "EXT_VULN_CRITICAL": "vulnerabilita' critica da tool esterno",
    "EXT_VULN_HIGH": "vulnerabilita' alta da tool esterno",
    "EXT_VULN_MEDIUM": "vulnerabilita' media da tool esterno",
    "EXT_SECRET_FOUND": "segreto trovato da tool esterno (redatto)",
    "EXT_WPSCAN_VULN": "vulnerabilita' WordPress da WPScan",
    "EXT_OPEN_RISKY_PORT": "porta rischiosa aperta da nmap",
}


def _finding_points(item: Mapping[str, Any]) -> int:
    """Punti di rischio di un finding (0 se irrilevante).

    I codici noti hanno un peso fisso documentato
    (``_FINDING_CODE_POINTS``), calibrato per la confidenza standard
    del codice. Se il finding dichiara esplicitamente confidenza
    bassa/debole, il peso scende al 40%: una prova incerta non pesa
    come una accertata. Gli altri codici usano severita' x confidenza
    (critical 40/25, high 25/15, medium 8, low 3, info 0).
    """
    code = str(item.get("code") or "")
    if code in _FINDING_CODE_POINTS:
        points = _FINDING_CODE_POINTS[code]
        if code in {"INF_SANCTIONS_NAME", "ENT_SANCTION_MATCH"}:
            params = item.get("params") if isinstance(item.get("params"), Mapping) else {}
            dynamic = _as_int(params.get("watchlist_points"))
            if dynamic is not None:
                # Classificazione anti-omonimia: debole/conflitto/PEP 0,
                # corroborata sanzioni max 30. Mai oltre il cap.
                return min(30, max(0, dynamic))
        if code.startswith("ARCHIVED_WEB_"):
            params = item.get("params") if isinstance(item.get("params"), Mapping) else {}
            age = _as_int(item.get("age_days"))
            if age is None:
                age = _as_int(params.get("age_days"))
            # Peso ridotto: recente 50%, <=1 anno 40%, <=2 anni 30%,
            # oltre 25%. Uno snapshot non prova il contenuto attuale.
            if age is None:
                factor = 0.4
            elif age <= 90:
                factor = 0.5
            elif age <= 365:
                factor = 0.4
            elif age <= 730:
                factor = 0.3
            else:
                factor = 0.25
            import math as _math
            points = max(1, _math.ceil(points * factor)) if points else 0
        if points and str(item.get("confidence", "")).lower() in {"low", "weak", "bassa", "debole"}:
            import math as _math
            return max(1, _math.ceil(points * 0.4))
        return points
    severity = str(item.get("severity", "info")).lower()
    if code.startswith("plugin:"):
        # Interpretazione di un plugin opt-in, non un fatto verificato:
        # severita'/confidenza dichiarate dal plugin non possono
        # valere come una prova critical accertata da osintr.
        severity = {"critical": "medium", "high": "medium"}.get(severity, severity)
    base = _FINDING_POINTS.get(severity, 0)
    if base == 0:
        return 0
    factor = _CONF_FACTOR.get(str(item.get("confidence", "medium")).lower(), 0.6)
    if severity == "critical":
        return 40 if factor >= 0.8 else 25
    if severity == "high":
        return 25 if factor >= 0.8 else 15
    return int(round(base * factor))


def _finding_detail(item: Mapping[str, Any]) -> str:
    """Frammento leggibile di un finding per le ragioni del verdetto."""
    code = str(item.get("code") or "?")
    label = _FINDING_LABELS.get(code)
    text = code
    if label:
        text += f" — {label}"
    text += (
        f" (severita' {item.get('severity', '?')}, "
        f"confidenza {item.get('confidence', '?')})"
    )
    if item.get("title"):
        text += f": {item['title']}"
    if item.get("detail"):
        text += f" — {item['detail']}"
    return text


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _levenshtein(a: str, b: str) -> int:
    """Distanza di Levenshtein (stringhe corte: provider di posta)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _is_transposition(a: str, b: str) -> bool:
    """True se ``b`` e' ``a`` con due caratteri adiacenti scambiati."""
    if len(a) != len(b):
        return False
    diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return (
        len(diff) == 2
        and diff[1] == diff[0] + 1
        and a[diff[0]] == b[diff[1]]
        and a[diff[1]] == b[diff[0]]
    )


def _looks_like_provider_typo(label: str) -> str | None:
    """Nome del provider noto a distanza 1 (o trasposizione) da ``label``."""
    label = (label or "").strip().lower()
    if not label:
        return None
    for provider in _KNOWN_MAIL_PROVIDERS:
        if label == provider:
            return None
        if _levenshtein(label, provider) == 1 or _is_transposition(label, provider):
            return provider
    return None


def _ip_in_untrusted_range(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(addr in net for net in _UNTRUSTED_RESOLUTION_RANGES)


def _ip_is_global(ip: str) -> bool | None:
    try:
        return ipaddress.ip_address(str(ip).strip()).is_global
    except ValueError:
        return None


def _source_statuses(report: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for source, status in _mapping(report.get("source_status")).items():
        out[str(source)] = str(_mapping(status).get("status", ""))
    return out


def _all_findings(report: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    found: list[Mapping[str, Any]] = []
    for key in ("findings", "site_findings"):
        value = report.get(key)
        if isinstance(value, list):
            found.extend(item for item in value if isinstance(item, Mapping))
    # Forensics email/documenti (0.11.0): finding annidati nelle sezioni.
    # Crypto euristico e tool esterni (0.13.0): idem, persistiti nelle
    # sezioni e ricalcolabili offline dal JSON salvato.
    for key in (
        "email_forensics",
        "document_forensics",
        "crypto_heuristic",
        "external_tools",
    ):
        section = report.get(key)
        if isinstance(section, Mapping) and isinstance(section.get("findings"), list):
            found.extend(
                item for item in section["findings"] if isinstance(item, Mapping)
            )
    # Red flag homepage persistite in http_fingerprint: sono finding di
    # sito a tutti gli effetti anche se site_findings non e' stato
    # generato (es. nessun PDF forense). Sintesi offline, senza rete,
    # deduplicata per codice per non contare due volte lo stesso segnale.
    fingerprint = _mapping(report.get("http_fingerprint"))
    flags = _mapping(fingerprint.get("content_red_flags"))
    existing = {str(item.get("code") or "") for item in found}
    for flag, code in (
        ("noindex", "WEB_NOINDEX"),
        ("client_area", "WEB_CLIENT_AREA"),
        ("crypto_arbitrage", "WEB_CRYPTO_ARBITRAGE"),
        ("return_promise", "WEB_RETURN_PROMISE"),
    ):
        if flags.get(flag) is True and code not in existing:
            found.append({"code": code, "severity": "medium", "confidence": "high", "kind": "site"})
    # Homepage archiviata (fallback diretto irraggiungibile): finding
    # separati ARCHIVED_*, solo se non ci sono gia' quelli diretti.
    archived = _mapping(report.get("archived_homepage"))
    if archived.get("available") is True and not flags:
        aflags = _mapping(archived.get("content_red_flags"))
        existing = {str(item.get("code") or "") for item in found}
        for flag, code in (
            ("noindex", "ARCHIVED_WEB_NOINDEX"),
            ("client_area", "ARCHIVED_WEB_CLIENT_AREA"),
            ("crypto_arbitrage", "ARCHIVED_WEB_CRYPTO_ARBITRAGE"),
            ("return_promise", "ARCHIVED_WEB_RETURN_PROMISE"),
        ):
            if aflags.get(flag) is True and code not in existing:
                found.append({
                    "code": code, "severity": "medium", "confidence": "medium",
                    "kind": "site_archived",
                    "age_days": archived.get("age_days"),
                    "title": (
                        f"snapshot {archived.get('source_label') or archived.get('source')} "
                        f"del {archived.get('snapshot_date') or 'data n/d'} "
                        f"({archived.get('age_label') or 'eta n/d'}): non prova il contenuto attuale"
                    ),
                })
    return found


def _values_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def _site_content_available(report: Mapping[str, Any], statuses: Mapping[str, str]) -> bool:
    if isinstance(report.get("site_findings"), list):
        return True
    fingerprint = _mapping(report.get("http_fingerprint"))
    return bool(fingerprint) and statuses.get("http_fingerprint") == "ok"


_LEGAL_OPACITY_CODES = {"ENT_NO_ENTITY", "WEB_LEGAL_MISSING", "WEB_LEGAL_THIN"}
_REGULATORY_CONTENT_CODES = {
    "WEB_CRYPTO_ARBITRAGE",
    "WEB_CLIENT_AREA",
    "WEB_RETURN_PROMISE",
}
_REGULATORY_ARCHIVED_CODES = {
    "ARCHIVED_WEB_CRYPTO_ARBITRAGE",
    "ARCHIVED_WEB_CLIENT_AREA",
    "ARCHIVED_WEB_RETURN_PROMISE",
}
# Codici che descrivono un unico segnale del sito: una seconda occorrenza
# (findings + site_findings) e' un duplicato, non una seconda prova.
_SINGLE_SIGNAL_CODES = _LEGAL_OPACITY_CODES | _REGULATORY_CONTENT_CODES | {
    "WEB_NOINDEX",
    "ARCHIVED_WEB_NOINDEX",
    "WEB_HEADERS_MISSING",
    "WEB_COOKIES",
    "WEB_ADMIN_PANEL",
    "WEB_OLD_SERVER",
    "DOM_YOUNG",
    "ENT_VAT_INVALID",
    "ENT_DOMAIN_BEFORE_INCORP",
    "INF_TYPO_REGISTERED",
    "INF_TYPO_SAME_IP",
    "INF_DARKWEB_HITS",
    "INF_ABUSE_IP",
    "INF_NO_WAYBACK",
    "INF_EXPOSED_PORTS",
    "INF_RELATED_DOMAINS",
    "GEO_ADDRESS_VAGUE",
    "GEO_COUNTRY_MISMATCH",
    "GEO_ADDRESS_NOT_FOUND",
}

_SIGNAL_GROUPS = {
    "ofac_match": "sanzioni",
    "virustotal_malicious": "threat_intel",
    "virustotal_suspicious": "threat_intel",
    "otx_pulse": "threat_intel",
    "abusech_malicious": "threat_intel",
    "abuseipdb": "reputazione_ip",
    "greynoise_malicious": "reputazione_ip",
    "greynoise_suspicious": "reputazione_ip",
    "urlscan_malicious": "threat_intel",
    "breach": "breach",
    "hudsonrock_stealer": "breach",
    "hudsonrock_domain": "breach",
    "icij_strong_match": "registri",
    "kev_known_exploited": "vulnerabilita",
    "regulator_warning": "provvedimento_regolatore",
    "casp_absent_client_services": "regolatorio_crypto",
    "casp_absent_archived_client_services": "regolatorio_crypto_archiviato",
    "darkweb": "intelligencex",
    "registry_inactive": "registri",
    "provider_typo": "typosquat",
    "typosquat": "typosquat",
    "ip_non_global": "infrastruttura",
}


def _finding_group(code: str) -> str:
    if code in _LEGAL_OPACITY_CODES:
        return "opacita_legale"
    if code in _REGULATORY_CONTENT_CODES:
        return "regolatorio_crypto"
    if code in _REGULATORY_ARCHIVED_CODES:
        return "regolatorio_crypto_archiviato"
    if code in ("INF_TYPO_REGISTERED", "INF_TYPO_SAME_IP"):
        return "typosquat"
    if code == "INF_DARKWEB_HITS":
        return "intelligencex"
    if code == "INF_ABUSE_IP":
        return "reputazione_ip"
    if code.startswith("ENT_"):
        return "opacita_societaria"
    if code.startswith("DOM_"):
        return "dominio"
    return "finding"


def _fold_finding_text(value: Any) -> str:
    """Chiave dedup: case/accenti/punteggiatura/spazi non creano prove nuove."""

    text = unicodedata.normalize("NFKD", str(value or "").casefold())
    text = "".join(char for char in text if not unicodedata.combining(char))
    return re.sub(r"[^a-z0-9]+", " ", text).strip()


def compute_verdict(report: Mapping[str, Any]) -> dict[str, Any]:
    """Calcola il verdetto di un report gia' raccolto (nessuna rete).

    Non solleva eccezioni su dati mancanti o malformati: in assenza di
    evidenze il risultato e' DA VERIFICARE con punteggio 0.
    """

    if not isinstance(report, Mapping):
        report = {}
    target = str(report.get("target") or report.get("target_normalized") or "?")
    target_type = str(report.get("type") or "unknown")
    statuses = _source_statuses(report)
    from .outcomes import source_outcomes as _source_outcomes
    outcomes = _source_outcomes(report, statuses)
    blocked_sources = sorted(k for k,v in outcomes.items() if v["is_blocked"])
    errors = report.get("errors")
    error_sources = {
        str(item.get("source"))
        for item in (errors if isinstance(errors, list) else [])
        if isinstance(item, Mapping) and item.get("source")
    }

    risk: list[dict[str, Any]] = []  # {"code", "points", "reason"}
    trust: list[dict[str, Any]] = []  # {"code", "points", "reason"}
    uncertain: list[str] = []
    clean_checks: list[str] = []
    # Breakdown strutturato segnale per segnale (v0.16.0): ogni
    # contributo ha raw/counted/group e il motivo di eventuale
    # duplicato/cap. Somma counted_points == punti_rischio.
    contributions: list[dict[str, Any]] = []
    cap_notes: list[str] = []

    def add_contribution(
        code: str,
        raw_points: int,
        counted_points: int,
        group: str,
        duplicate_or_cap_reason: str | None = None,
    ) -> None:
        contributions.append(
            {
                "code": code,
                "raw_points": int(raw_points),
                "counted_points": int(counted_points),
                "group": group,
                "duplicate_or_cap_reason": duplicate_or_cap_reason,
            }
        )

    def add_risk(
        code: str,
        points: int,
        reason: str,
        *,
        raw_points: int | None = None,
        group: str | None = None,
        duplicate_or_cap_reason: str | None = None,
    ) -> None:
        risk.append({"code": code, "points": points, "reason": reason})
        add_contribution(
            code,
            points if raw_points is None else raw_points,
            points,
            group or _SIGNAL_GROUPS.get(code, "segnale"),
            duplicate_or_cap_reason,
        )

    def add_trust(code: str, points: int, label: str, reason: str) -> None:
        trust.append({"code": code, "points": points, "reason": reason})
        clean_checks.append(label)

    # ---- 1. OFAC / sanzioni: il segnale piu' forte, da solo decide.
    ofac_matches = report.get("ofac_matches")
    if isinstance(ofac_matches, list) and ofac_matches:
        add_risk(
            "ofac_match",
            60,
            f"sospetto perche': il target risulta in una lista sanzioni OFAC "
            f"({len(ofac_matches)} corrispondenze: "
            + ", ".join(str(m) for m in ofac_matches[:3]) + ")",
        )
    elif "ofac" in statuses or "sanctions_screening" in statuses:
        add_trust(
            "ofac_clean",
            5,
            "ofac",
            "controllo OFAC eseguito senza corrispondenze",
        )

    # ---- 2. Finding (inclusi quelli di sito persistiti): punti per codice.
    # I codici noti pesano quanto in _FINDING_CODE_POINTS; gli altri
    # usano severita' x confidenza. I finding di tipo "limit" non contano.
    # Ogni finding diventa una riga di score_breakdown.finding_contributions
    # con raw/counted/group e motivo di duplicato/cap: niente doppi
    # conteggi silenziosi (typosquat/IntelX/AbuseIPDB strutturati sotto,
    # opacita' legale, occorrenze ripetute dello stesso segnale).
    scored: list[tuple[int, Mapping[str, Any]]] = []
    for item in _all_findings(report):
        if str(item.get("kind", "")) == "limit":
            continue
        points = _finding_points(item)
        if points > 0:
            scored.append((points, item))

    # Duplicati finding <-> segnale strutturato conteggiato sotto.
    duplicate_reasons: dict[str, str] = {}
    if _as_int(_mapping(report.get("darkweb")).get("count")):
        duplicate_reasons["INF_DARKWEB_HITS"] = (
            "duplicato del segnale strutturato IntelligenceX (darkweb): "
            "conteggiato una sola volta li'"
        )
    abuse_score_pre = _as_int(
        _mapping(report.get("abuseipdb")).get("abuse_confidence_score")
    )
    if abuse_score_pre is not None and abuse_score_pre >= 25:
        duplicate_reasons["INF_ABUSE_IP"] = (
            "duplicato del segnale strutturato AbuseIPDB: conteggiato "
            "una sola volta li'"
        )
    similar_pre = _mapping(report.get("similar_domains"))
    registered_pre = similar_pre.get("registered_found")
    if isinstance(registered_pre, list) and registered_pre:
        ips_pre = {
            str(item.get("resolved_ip"))
            for item in registered_pre
            if isinstance(item, Mapping) and item.get("resolved_ip")
        }
        # Solo se il segnale strutturato typosquat verra' davvero
        # conteggiato (non quando le risoluzioni sono CGNAT inaffidabili).
        if not (ips_pre and all(_ip_in_untrusted_range(ip) for ip in ips_pre)):
            for code in ("INF_TYPO_REGISTERED", "INF_TYPO_SAME_IP"):
                duplicate_reasons[code] = (
                    "duplicato del segnale strutturato typosquat "
                    "(similar_domains): conteggiato una sola volta li'"
                )

    # Righe contributo finding: counted iniziale = raw, poi duplicati,
    # cap opacita' legale e cap totale finding riducono con motivo.
    finding_rows: list[dict[str, Any]] = []
    seen_single: set[str] = set()
    seen_exact: set[tuple[str, str, str]] = set()
    for index, (points, item) in enumerate(scored):
        code = str(item.get("code") or "?")
        row: dict[str, Any] = {
            "code": code,
            "raw_points": points,
            "counted_points": points,
            "group": _finding_group(code),
            "duplicate_or_cap_reason": None,
            "_index": index,
            "_item": item,
        }
        exact = (
            code.upper(),
            _fold_finding_text(item.get("title")),
            _fold_finding_text(item.get("detail")),
        )
        if code in duplicate_reasons:
            row["counted_points"] = 0
            row["duplicate_or_cap_reason"] = duplicate_reasons[code]
        elif exact in seen_exact or (
            code in _SINGLE_SIGNAL_CODES and code in seen_single
        ):
            row["counted_points"] = 0
            row["duplicate_or_cap_reason"] = (
                "occorrenza ripetuta dello stesso segnale: conteggiato "
                "una sola volta"
            )
        seen_exact.add(exact)
        if code in _SINGLE_SIGNAL_CODES:
            seen_single.add(code)
        finding_rows.append(row)

    # Cap opacita' legale 25: ENT_NO_ENTITY + pagine legali assenti/
    # brevi sono facce dello stesso segnale. Allocazione ai piu' forti.
    legal_rows = [
        r for r in finding_rows if r["group"] == "opacita_legale" and r["counted_points"]
    ]
    legal_raw = sum(r["counted_points"] for r in legal_rows)
    if legal_raw > LEGAL_OPACITY_CAP:
        remaining = LEGAL_OPACITY_CAP
        for row in sorted(legal_rows, key=lambda r: (-r["raw_points"], r["_index"])):
            allowed = max(0, min(row["counted_points"], remaining))
            if allowed < row["counted_points"]:
                row["duplicate_or_cap_reason"] = (
                    f"cap gruppo opacita_legale {LEGAL_OPACITY_CAP}: "
                    "soggetto giuridico/pagine legali sono la stessa "
                    "opacita', non prove indipendenti"
                )
                row["counted_points"] = allowed
            remaining -= allowed

    # Cap gruppo plugin: molti finding dello stesso plugin (o di piu'
    # plugin) sono un'unica fonte non verificata, non prove indipendenti.
    plugin_rows = [
        r for r in finding_rows
        if str(r["code"]).startswith("plugin:") and r["counted_points"]
    ]
    if sum(r["counted_points"] for r in plugin_rows) > PLUGIN_FINDING_CAP:
        remaining = PLUGIN_FINDING_CAP
        for row in sorted(plugin_rows, key=lambda r: (-r["raw_points"], r["_index"])):
            allowed = max(0, min(row["counted_points"], remaining))
            if allowed < row["counted_points"]:
                row["duplicate_or_cap_reason"] = (
                    f"cap gruppo plugin {PLUGIN_FINDING_CAP}: output plugin "
                    "non verificato da osintr, una sola fonte"
                )
                row["counted_points"] = allowed
            remaining -= allowed

    # Cap totale finding 50: tagliati prima i contributi piu' deboli,
    # cosi' le prove forti restano intere e l'aritmetica e' leggibile.
    counted_pre_cap = sum(r["counted_points"] for r in finding_rows)
    if counted_pre_cap > MAX_FINDING_POINTS:
        excess = counted_pre_cap - MAX_FINDING_POINTS
        for row in sorted(
            (r for r in finding_rows if r["counted_points"] > 0),
            key=lambda r: (r["raw_points"], r["_index"]),
        ):
            if excess <= 0:
                break
            cut = min(row["counted_points"], excess)
            row["counted_points"] -= cut
            row["duplicate_or_cap_reason"] = (
                f"cap totale finding {MAX_FINDING_POINTS}: contributi "
                "piu' deboli ridotti per primi"
            )
            excess -= cut

    finding_points = sum(r["counted_points"] for r in finding_rows)
    for row in finding_rows:
        add_contribution(
            row["code"],
            row["raw_points"],
            row["counted_points"],
            row["group"],
            row["duplicate_or_cap_reason"],
        )
    if finding_points:
        worst = sorted(
            (r for r in finding_rows if r["counted_points"] > 0),
            key=lambda r: (-r["counted_points"], r["_index"]),
        )[:3]
        detail = "; ".join(_finding_detail(r["_item"]) for r in worst)
        breakdown_parts = []
        legal_counted = sum(
            r["counted_points"] for r in finding_rows if r["group"] == "opacita_legale"
        )
        if legal_counted:
            breakdown_parts.append(
                f"opacita' legale {legal_counted} punti con cap gruppo {LEGAL_OPACITY_CAP}"
            )
        nonlegal = [
            f"{r['code']} +{r['counted_points']}"
            for r in finding_rows
            if r["group"] != "opacita_legale" and r["counted_points"] > 0
        ]
        other_counted = finding_points - legal_counted
        if other_counted:
            breakdown_parts.append(
                f"altri finding {other_counted} punti"
                + (f" ({', '.join(nonlegal[:4])})" if nonlegal else "")
            )
        cap_note = "; dettaglio: " + " + ".join(breakdown_parts) if breakdown_parts else ""
        # Segnale aggregato per ragioni/signals: il contributo per
        # segnale e' gia' nelle righe finding qui sopra, quindi niente
        # add_risk (doppio conteggio nel breakdown).
        risk.append(
            {
                "code": "findings",
                "points": finding_points,
                "reason": (
                    f"sospetto perche': i finding raccolti segnalano rischio "
                    f"({finding_points} {'punto' if finding_points == 1 else 'punti'}): "
                    f"{detail}{cap_note}"
                ),
            }
        )

    # ---- 3. Threat intel strutturata (solo campi con significato noto).
    vt = _mapping(report.get("virustotal"))
    if vt:
        malicious = _as_int(vt.get("motori_malevoli"))
        suspicious = _as_int(vt.get("motori_sospetti"))
        total = _as_int(vt.get("totale_motori")) or 0
        if malicious:
            add_risk(
                "virustotal_malicious",
                40,
                f"sospetto perche': VirusTotal segnala {malicious} motori malevoli "
                f"su {total} per {target}",
            )
        elif suspicious:
            add_risk(
                "virustotal_suspicious",
                15,
                f"sospetto perche': VirusTotal segnala {suspicious} motori sospetti "
                f"su {total} per {target} (nessuno malevolo)",
            )
        elif str(vt.get("verdetto", "")).lower() == "pulito" and total >= 10:
            add_trust(
                "virustotal_clean",
                10,
                "virustotal",
                f"VirusTotal pulito: 0 motori malevoli su {total}",
            )

    otx = _mapping(report.get("otx"))
    if otx:
        pulses = _as_int(otx.get("numero_pulse")) or 0
        if otx.get("in_pulse") is True or pulses > 0:
            add_risk(
                "otx_pulse",
                35 if pulses >= 3 else 25,
                f"sospetto perche': AlienVault OTX associa {target} a {pulses} "
                f"pulse di minacce (indicatori della community, da incrociare)",
            )
        elif otx.get("in_pulse") is False:
            add_trust(
                "otx_clean", 5, "otx", "AlienVault OTX: nessun pulse associato"
            )

    # abuse.ch (URLhaus + ThreatFox + MalwareBazaar): un riscontro e' un
    # segnale forte "noto malevolo" (+40, come VirusTotal); un controllo
    # eseguito senza riscontri e' un segnale di fiducia debole (+5).
    # Un "nessun riscontro" non cancella mai un rischio forte da altre
    # fonti: i trust si sommano solo fino al tetto (vedi sotto).
    abusech = _mapping(report.get("abusech"))
    if abusech:
        if abusech.get("malicious") is True:
            services = abusech.get("servizi_con_riscontro")
            names = (
                ", ".join(str(s) for s in services[:2])
                if isinstance(services, list) and services
                else "abuse.ch"
            )
            add_risk(
                "abusech_malicious",
                40,
                f"sospetto perche': abuse.ch segnala {target} come noto "
                f"malevolo ({names})",
            )
        elif abusech.get("malicious") is False:
            add_trust(
                "abusech_clean",
                5,
                "abuse.ch",
                "abuse.ch: nessun riscontro su URLhaus, ThreatFox e "
                "MalwareBazaar",
            )

    abuse = _mapping(report.get("abuseipdb"))
    if abuse:
        score = _as_int(abuse.get("abuse_confidence_score"))
        if score is not None:
            infra_text = " ".join(
                str(value or "")
                for value in (
                    abuse.get("isp"),
                    _mapping(report.get("ip_info")).get("isp"),
                    _mapping(report.get("ip_info")).get("org"),
                    _mapping(report.get("ip_info")).get("as"),
                    _mapping(report.get("http_fingerprint")).get("server_header"),
                    " ".join(str(x) for x in _values_list(_mapping(report.get("http_fingerprint")).get("technologies"))),
                )
            ).lower()
            shared_markers = (
                "cloudflare", "squarespace", "wix", "wordpress.com", "automattic",
                "shopify", "fastly", "akamai", "amazon", "aws", "google",
                "microsoft", "azure", "namecheap", "godaddy", "ovh",
                "digitalocean", "hostinger", "cdn", "shared hosting",
            )
            cohosted = _mapping(report.get("reverse_ip")).get("co_hosted_domains")
            shared_ip = any(marker in infra_text for marker in shared_markers) or (
                isinstance(cohosted, list) and len(cohosted) >= 10
            )
            base_points = 35 if score >= 75 else 25 if score >= 50 else 12 if score >= 25 else 0
            if base_points:
                points = max(2, math.ceil(base_points * 0.35)) if shared_ip else base_points
                shared_note = (
                    "; IP di CDN/hosting condiviso: peso ridotto perche' le segnalazioni possono riguardare altri siti sullo stesso IP"
                    if shared_ip
                    else ""
                )
                add_risk(
                    "abuseipdb",
                    points,
                    f"sospetto perche': AbuseIPDB assegna all'IP un punteggio di "
                    f"abuso di {score}/100{shared_note}",
                    raw_points=base_points,
                    duplicate_or_cap_reason=(
                        "riduzione IP CDN/hosting condiviso (x0,35): le "
                        "segnalazioni possono riguardare altri siti sullo "
                        "stesso IP; INF_ABUSE_IP duplicato conteggiato 0"
                        if shared_ip
                        else None
                    ),
                )
            elif score == 0:
                add_trust(
                    "abuseipdb_clean",
                    5,
                    "abuseipdb",
                    "AbuseIPDB: punteggio di abuso 0/100",
                )

    grey = _mapping(report.get("greynoise"))
    if grey:
        classification = str(grey.get("classification") or "").lower()
        if classification == "malicious":
            add_risk(
                "greynoise_malicious",
                30,
                "sospetto perche': GreyNoise classifica l'IP come malevolo",
            )
        elif classification == "suspicious":
            add_risk(
                "greynoise_suspicious",
                12,
                "sospetto perche': GreyNoise classifica l'IP come sospetto",
            )
        elif classification == "benign" or grey.get("riot") is True:
            add_trust(
                "greynoise_clean",
                5,
                "greynoise",
                "GreyNoise: IP benigno o di servizio noto (RIOT)",
            )

    urlscan = _mapping(report.get("urlscan_search"))
    if urlscan:
        malicious_count = _as_int(urlscan.get("malicious_count")) or 0
        verdict = str(urlscan.get("verdict") or "").lower()
        total = _as_int(urlscan.get("total")) or 0
        if malicious_count > 0 or verdict == "malevolo":
            add_risk(
                "urlscan_malicious",
                35,
                f"sospetto perche': urlscan.io segnala {malicious_count} scansioni "
                f"malevole per {target}",
            )
        elif verdict == "pulito" and total > 0:
            add_trust(
                "urlscan_clean",
                8,
                "urlscan_search",
                f"urlscan.io pulito: {total} scansioni pubbliche, nessuna malevola",
            )

    # ---- 4. Breach e dark web.
    # XposedOrNot (modern_checks.breaches) e LeakCheck (modern_checks.
    # leakcheck) sono due viste sullo stesso segnale: +15 una sola
    # volta anche se entrambe confermano (nessun doppio conteggio).
    modern = _mapping(report.get("modern_checks"))
    breaches = _mapping(modern.get("breaches"))
    leakcheck = _mapping(modern.get("leakcheck"))
    breach_found = (
        breaches.get("found_in_breaches") is True
        or leakcheck.get("found_in_breaches") is True
    )
    if breach_found:
        count = _as_int(breaches.get("breach_count")) or _as_int(
            leakcheck.get("found_count")
        ) or 0
        sources = []
        if breaches.get("found_in_breaches") is True:
            sources.append("XposedOrNot")
        if leakcheck.get("found_in_breaches") is True:
            sources.append("LeakCheck")
        add_risk(
            "breach",
            15,
            f"sospetto perche': l'indirizzo risulta in {count} violazioni di "
            f"dati (breach) note ({', '.join(sources)})",
        )
    elif breaches.get("found_in_breaches") is False:
        add_trust(
            "breaches_clean",
            5,
            "breaches",
            "nessuna violazione di dati nota per l'indirizzo",
        )

    # Hudson Rock: email/username nei log infostealer = credenziali
    # rubate da una macchina infetta (+20, rischio compromissione/
    # impersonificazione); dominio con dipendenti infetti +10. Non e'
    # un illecito del titolare: la ragione lo dice esplicitamente.
    hudson = _mapping(modern.get("hudsonrock")) or _mapping(
        report.get("hudsonrock")
    )
    if hudson:
        if hudson.get("in_stealer_logs") is True:
            add_risk(
                "hudsonrock_stealer",
                20,
                "sospetto perche': Hudson Rock trova l'identita' nei log "
                "di infostealer (credenziali rubate da una macchina "
                "infetta): rischio di compromissione/impersonificazione, "
                "non un illecito del titolare",
            )
        else:
            employees = _as_int(hudson.get("employees_infected")) or 0
            if employees > 0:
                add_risk(
                    "hudsonrock_domain",
                    10,
                    f"sospetto perche': Hudson Rock segnala {employees} "
                    f"dipendenti con macchine infette da infostealer per "
                    f"il dominio (credenziali aziendali a rischio)",
                )

    # ICIJ Offshore Leaks: conta solo un match forte (score >= 90),
    # +15 con avvertenza omonimia; match deboli informativi (0 punti).
    # Comparire nei leak non prova un illecito (disclaimer ICIJ).
    icij = _mapping(report.get("icij"))
    # Ricalcolo dai match (0.18.9): il flag strong_match salvato da
    # versioni vecchie non basta. Forte = score>=90/match, tipo non
    # Address, nome completo (token >=5 della query nel candidato);
    # acronimo breve da solo = debole, 0 punti.
    _icij_strong = False
    if icij:
        from .watchlist import assess_watchlist_candidate as _assess_watchlist

        _target_value = report.get("target")
        if isinstance(_target_value, Mapping):
            _target_value = _target_value.get("value") or _target_value.get("normalized")
        _query = str(icij.get("query") or report.get("company_name")
                     or report.get("name") or _target_value or "")
        for _m in icij.get("matches") or []:
            if not isinstance(_m, Mapping):
                continue
            if str(_m.get("type") or "").lower() == "address":
                continue
            _score = _m.get("score")
            if not (_m.get("match") is True or (
                    isinstance(_score, (int, float))
                    and not isinstance(_score, bool)
                    and _score == _score and abs(_score) != float("inf")
                    and float(_score) >= 90)):
                continue
            _assessment = _assess_watchlist(
                _query,
                {"name": _m.get("name"), "category": "watchlist",
                 "type": _m.get("type")},
            )
            if _assessment["classification"] in {
                "possible", "probable", "corroborated"
            }:
                _icij_strong = True
                break
    if icij and _icij_strong:
        add_risk(
            "icij_strong_match",
            15,
            "sospetto perche': match forte nel database ICIJ Offshore "
            "Leaks (Panama/Pandora Papers) — dato da leak giornalistico, "
            "possibile omonimo e nessuna prova di illecito: da "
            "corroborare con altre fonti",
        )

    # CISA KEV: una CVE del target con sfruttamento attivo confermato
    # vale +15 una sola volta (segnale da valutare: non prova che il
    # target sia vulnerabile/non patchato). EPSS informativo (0 punti).
    kev = _mapping(report.get("kev"))
    kev_hits = kev.get("known_exploited")
    if isinstance(kev_hits, list) and kev_hits:
        kev_cves = ", ".join(
            str(item.get("cve"))
            for item in kev_hits
            if isinstance(item, Mapping) and item.get("cve")
        )
        add_risk(
            "kev_known_exploited",
            15,
            "sospetto perche': CISA KEV segnala sfruttamento attivo "
            f"confermato per {kev_cves or 'una CVE del target'} — "
            "verificare patching, non e' prova che il target sia "
            "vulnerabile",
        )

    # Registri regolatori ESMA/CONSOB (prove concrete, dicembre 2026).
    # Presenza in NCASP (entita' non conformi, decisioni CONSOB
    # incluse) = provvedimento di un'autorita': +40. Autorizzazione
    # CASP presente = segnale di fiducia. Assenza CASP: +15 SOLO se
    # il contenuto mostra servizi crypto ai clienti (area clienti o
    # arbitraggio/promesse): chi opera solo sul patrimonio proprio
    # non ha bisogno di autorizzazione, l'assenza da sola non prova
    # nulla e non viene punita.
    regulators = _mapping(report.get("regulators"))
    if regulators:
        non_compliant = regulators.get("non_compliant")
        authorized = regulators.get("authorized_casp")
        _regulator_rows = [
            row for row in non_compliant if isinstance(row, Mapping)
        ] if isinstance(non_compliant, list) else []
        if _regulator_rows and not any(
            isinstance(row.get("assessment"), Mapping) for row in _regulator_rows
        ):
            # Report salvati: riclassifica offline. Dominio esatto forte,
            # nome generico/sottostringa debole a 0 punti.
            from .watchlist import assess_watchlist_candidate as _assess_reg

            _reg_target = report.get("target")
            if isinstance(_reg_target, Mapping):
                _reg_target = _reg_target.get("value") or _reg_target.get("normalized")
            _reg_query = str(regulators.get("query") or _reg_target or "")
            _reg_host = _reg_query.lower().removeprefix("www.").rstrip(".")
            _recalculated = []
            for row in _regulator_rows:
                _website = str(row.get("website") or "").lower()
                _assessment = _assess_reg(
                    _reg_query,
                    {"name": row.get("name"),
                     "aliases": [row.get("commercial_name")],
                     "category": "watchlist", "type": "organizzazione",
                     "countries": [row.get("home_member_state")]},
                    entity_type="organizzazione",
                )
                _legacy_matched_row = not any(
                    row.get(key) for key in (
                        "name", "commercial_name", "website", "lei",
                    )
                )
                if _legacy_matched_row or row.get("match_basis") == "domain_exact":
                    _assessment = {
                        **_assessment, "classification": "corroborated",
                        "points": 40,
                    }
                elif _reg_host and "." in _reg_host and _reg_host in _website:
                    _assessment = {
                        **_assessment, "classification": "corroborated",
                        "points": 40,
                    }
                elif _assessment["classification"] in {"probable", "corroborated"}:
                    _assessment = {**_assessment, "points": 40}
                elif _assessment["classification"] == "possible":
                    _assessment = {**_assessment, "points": 20}
                _recalculated.append({**row, "assessment": _assessment})
            _regulator_rows = _recalculated
        _regulator_points = max(
            (
                int((row.get("assessment") or {}).get("points") or 0)
                if isinstance(row.get("assessment"), Mapping) else 0
                for row in _regulator_rows
            ),
            default=0,
        )
        if _regulator_rows and _regulator_points:
            first = max(
                _regulator_rows,
                key=lambda row: int((row.get("assessment") or {}).get("points") or 0)
                if isinstance(row.get("assessment"), Mapping) else 0,
            )
            add_risk(
                "regulator_warning",
                _regulator_points,
                "sospetto perche': presente nel registro ESMA delle "
                "entita' crypto non conformi"
                + (
                    f" (autorita': {first.get('authority')}, decisione "
                    f"{first.get('decision_date') or 'n/d'})"
                    if first.get("authority")
                    else ""
                )
                + " — provvedimento di un'autorita' nazionale per "
                "servizi senza autorizzazione",
            )
        elif isinstance(authorized, list) and any(
            isinstance(row, Mapping)
            and (
                (
                    isinstance(row.get("assessment"), Mapping)
                    and int(row["assessment"].get("points") or 0) > 0
                )
                or row.get("match_basis") == "domain_exact"
                or not any(
                    row.get(key) for key in (
                        "name", "commercial_name", "website", "lei",
                    )
                )
            )
            for row in authorized
        ):
            first = next(
                row for row in authorized
                if isinstance(row, Mapping)
                and (
                    (
                        isinstance(row.get("assessment"), Mapping)
                        and int(row["assessment"].get("points") or 0) > 0
                    )
                    or row.get("match_basis") == "domain_exact"
                    or not any(
                        row.get(key) for key in (
                            "name", "commercial_name", "website", "lei",
                        )
                    )
                )
            )
            # Variabile intermedia: niente backslash nelle espressioni
            # f-string (sintassi PEP 701, solo Python 3.12+; serve 3.10).
            authority = first.get("authority") or "autorita' nazionale"
            add_trust(
                "casp_authorized",
                10,
                "regulators",
                "registro ESMA: prestatore crypto autorizzato MiCA "
                f"({authority})",
            )
        else:
            fingerprint = _mapping(report.get("http_fingerprint"))
            flags = _mapping(fingerprint.get("content_red_flags"))
            client_services = bool(
                flags.get("client_area")
                or flags.get("crypto_arbitrage")
                or flags.get("return_promise")
            )
            if client_services and flags.get("crypto_services_mentioned"):
                # Gruppo regolatorio cap 30 (v0.16.0): arbitraggio/
                # area clienti/promesse gia' conteggiati come finding
                # e assenza CASP sono la stessa condotta, non prove
                # indipendenti. Il CASP conta solo il residuo del cap.
                group_counted = sum(
                    c["counted_points"]
                    for c in contributions
                    if c["group"] == "regolatorio_crypto"
                )
                casp_counted = max(
                    0, min(20, REGULATORY_CRYPTO_CAP - group_counted)
                )
                cap_reason = (
                    f"cap gruppo regolatorio_crypto {REGULATORY_CRYPTO_CAP}: "
                    f"contenuto crypto ai clienti gia' conteggiato "
                    f"{group_counted} punti, assenza CASP conta il residuo"
                    if casp_counted < 20
                    else None
                )
                reason = (
                    "sospetto perche': il sito offre servizi crypto ai "
                    "clienti (area clienti/arbitraggio) ma non risulta "
                    "nel registro ESMA dei CASP autorizzati MiCA — dal "
                    "1 luglio 2026 l'autorizzazione e' obbligatoria "
                    "nell'UE; l'assenza non prova un illecito se "
                    "l'attivita' fosse solo sul patrimonio proprio"
                )
                if cap_reason:
                    reason += (
                        f"; peso ridotto a +{casp_counted} (da +20) per "
                        f"cap gruppo regolatorio {REGULATORY_CRYPTO_CAP}: "
                        "arbitraggio/area clienti e assenza CASP sono la "
                        "stessa condotta, non prove indipendenti"
                    )
                if casp_counted > 0:
                    add_risk(
                        "casp_absent_client_services",
                        casp_counted,
                        reason,
                        raw_points=20,
                        duplicate_or_cap_reason=cap_reason,
                    )
                else:
                    add_contribution(
                        "casp_absent_client_services",
                        20,
                        0,
                        "regolatorio_crypto",
                        cap_reason,
                    )
                    cap_notes.append(reason)
            else:
                archived = _mapping(report.get("archived_homepage"))
                aflags = _mapping(archived.get("content_red_flags"))
                archived_services = bool(
                    archived.get("available") is True
                    and (aflags.get("client_area") or aflags.get("crypto_arbitrage") or aflags.get("return_promise"))
                    and aflags.get("crypto_services_mentioned")
                )
                if archived_services:
                    age = _as_int(archived.get("age_days"))
                    raw_casp = 10 if age is not None and age <= 365 else 5
                    group_counted = sum(
                        c["counted_points"]
                        for c in contributions
                        if c["group"] == "regolatorio_crypto_archiviato"
                    )
                    casp_counted = max(
                        0,
                        min(
                            raw_casp,
                            REGULATORY_CRYPTO_ARCHIVED_CAP - group_counted,
                        ),
                    )
                    cap_reason = (
                        f"cap gruppo regolatorio_crypto_archiviato "
                        f"{REGULATORY_CRYPTO_ARCHIVED_CAP}: contenuto "
                        f"archiviato gia' conteggiato {group_counted} punti"
                        if casp_counted < raw_casp
                        else None
                    )
                    reason = (
                        "sospetto perche': la homepage archiviata "
                        f"({archived.get('source_label') or archived.get('source')}, "
                        f"{archived.get('snapshot_date') or 'data n/d'}, "
                        f"{archived.get('age_label') or 'eta n/d'}) mostrava servizi "
                        "crypto ai clienti e l'entita' non risulta nel registro "
                        "ESMA CASP MiCA: peso ridotto perche' lo snapshot non "
                        "prova l'attivita' attuale"
                    )
                    if casp_counted > 0:
                        add_risk(
                            "casp_absent_archived_client_services",
                            casp_counted,
                            reason,
                            raw_points=raw_casp,
                            duplicate_or_cap_reason=cap_reason,
                        )
                    else:
                        add_contribution(
                            "casp_absent_archived_client_services",
                            raw_casp,
                            0,
                            "regolatorio_crypto_archiviato",
                            cap_reason,
                        )
                        cap_notes.append(reason)

    darkweb = _mapping(report.get("darkweb"))
    dark_count = _as_int(darkweb.get("count"))
    if dark_count:
        results = [item for item in _values_list(darkweb.get("results")) if isinstance(item, Mapping)]
        bucket_counts: dict[str, int] = {}
        weighted = 0.0
        for item in results:
            bucket = str(item.get("bucket") or "sconosciuto").lower()
            bucket_counts[bucket] = bucket_counts.get(bucket, 0) + 1
            if bucket in {"dns", "whois"}:
                weight = 1.0  # dataset pubblici DNS/WHOIS: presenza, non leak
            elif "leaks.logs" in bucket or "stealer" in bucket:
                weight = 4.0
            elif "darknet" in bucket or bucket in {"tor", "onion"}:
                weight = 8.0
            elif "leak" in bucket:
                weight = 6.0
            elif "paste" in bucket:
                weight = 5.0
            else:
                weight = 3.0
            weighted += weight
        if results:
            # Scala logaritmica: 1 WHOIS/DNS=2, mix sintetico 6 hit=6,
            # 10 leaks.logs=11; cap 20 solo per molti hit gravi.
            points = min(20, max(2, round(3 * math.log2(1 + weighted / 3))))
            breakdown = ", ".join(
                f"{bucket} x{count}" for bucket, count in sorted(bucket_counts.items())
            )
            caveat = (
                "DNS/WHOIS sono dataset pubblici e non provano leak; "
                "leaks.logs indica possibile esposizione credenziali, non un illecito del titolare"
            )
        else:
            points = 3 if dark_count == 1 else 6 if dark_count <= 5 else 10 if dark_count <= 20 else 15
            breakdown = "tipo riscontro non dettagliato"
            caveat = "confidenza ridotta senza dettaglio del tipo di riscontro"
        add_risk(
            "darkweb",
            points,
            f"sospetto perche': IntelligenceX trova {dark_count} riscontri per "
            f"{target} ({breakdown}); peso calibrato per numero/tipo: {caveat}",
        )

    # ---- 5. Registro societario.
    registry = _mapping(report.get("company_registry"))
    situation = str(
        registry.get("situacao_cadastral") or registry.get("status") or ""
    ).strip()
    if situation:
        if situation.lower() in _INACTIVE_REGISTRY:
            add_risk(
                "registry_inactive",
                25,
                f"sospetto perche': il registro societario indica la societa' "
                f"come {situation}",
            )
        elif situation.upper() == "ATIVA":
            add_trust(
                "registry_active",
                10,
                "company_registry",
                "registro societario: societa' attiva (ATIVA)",
            )

    # ---- 6. Email: dominio simile a un provider noto (typosquatting).
    if target_type in ("email", "domain"):
        domain_part = target.split("@")[-1] if target else ""
        from ..optional_libs import registrable_domain
        registrable = registrable_domain(domain_part) if domain_part else ""
        label = registrable.split(".")[0] if registrable else ""
        provider = _looks_like_provider_typo(label)
        if provider:
            add_risk(
                "provider_typo",
                15,
                f"sospetto perche': il dominio {domain_part} dista 1 carattere da "
                f"{provider} (provider noto): possibile typosquatting, da "
                f"verificare manualmente — non e' una prova",
            )

    # ---- 7. Dominio: typosquat registrati e IP risolto.
    if target_type == "domain":
        similar = _mapping(report.get("similar_domains"))
        registered = similar.get("registered_found")
        if isinstance(registered, list) and registered:
            ips = {
                str(item.get("resolved_ip"))
                for item in registered
                if isinstance(item, Mapping) and item.get("resolved_ip")
            }
            if ips and all(_ip_in_untrusted_range(ip) for ip in ips):
                uncertain.append(
                    f"le {len(registered)} varianti simili risultano registrate ma "
                    f"risolvono tutte in 198.18.x.x (intervallo CGNAT del proxy di "
                    f"egresso di questo ambiente): il dato non e' affidabile qui, "
                    f"da riverificare fuori da questo ambiente"
                )
            else:
                # Scala graduata prudente (v0.16.0): 1 variante puo'
                # essere un omonimo/registrazione difensiva (+2),
                # 2-9 varianti +4, >=10 +8. I finding INF_TYPO_*
                # duplicati contano 0 (vedi finding_contributions).
                points = (
                    8 if len(registered) >= 10 else 4 if len(registered) >= 2 else 2
                )
                add_risk(
                    "typosquat",
                    points,
                    f"sospetto perche': {len(registered)} varianti simili di "
                    f"{target} risultano registrate e risolvono (typosquat; "
                    "peso graduato per numero di varianti)",
                )
        dns = _mapping(report.get("dns"))
        a_records = dns.get("A")
        if isinstance(a_records, list) and a_records:
            ip = str(a_records[0])
            if _ip_in_untrusted_range(ip):
                uncertain.append(
                    f"l'IP risolto ({ip}) e' nell'intervallo 198.18.0.0/15 (CGNAT "
                    f"del proxy di egresso di questo ambiente): non e' un dato "
                    f"sul target reale e non viene conteggiato"
                )
            elif _ip_is_global(ip) is False:
                add_risk(
                    "ip_non_global",
                    10,
                    f"sospetto perche': {target} risolve su {ip}, un indirizzo "
                    f"non instradabile pubblicamente (intervallo riservato)",
                )

    # ---- 8. Telefono: validazione di base.
    phone = _mapping(report.get("phone_analysis"))
    if phone:
        if phone.get("valid") is True and not phone.get("error"):
            add_trust(
                "phone_valid",
                5,
                "phone_analysis",
                "numero valido secondo il piano di numerazione (phonenumbers)",
            )
        elif phone.get("valid") is False and not phone.get("error"):
            uncertain.append(
                "il numero e' possibile come formato ma non valido secondo "
                "il piano di numerazione: nessuna fiducia, da riverificare"
            )

    # ---- 9. Email: presenza su servizi (holehe).
    holehe = _mapping(report.get("holehe"))
    if holehe:
        found_count = _as_int(holehe.get("found_count")) or 0
        if found_count > 0:
            add_trust(
                "holehe_found",
                3,
                "holehe",
                f"email trovata su {found_count} servizi (holehe)",
            )

    # ---- 10. WHOIS presente (dominio): debole segnale di esistenza.
    whois = _mapping(report.get("whois"))
    if whois and str(whois.get("raw") or "").strip():
        add_trust(
            "whois_present", 3, "whois", "record WHOIS presente e leggibile"
        )

    # ---- Punteggio e copertura.
    risk_points = sum(s["points"] for s in risk)
    trust_offset = min(MAX_TRUST_OFFSET, sum(s["points"] for s in trust))
    if risk_points:
        # La fiducia riduce ma non azzera un segnale concreto:
        # typosquat +4 con controlli puliti resta score >=1 visibile.
        trust_offset = min(trust_offset, max(0, risk_points - 1))
    score = max(0, min(100, risk_points - trust_offset))
    total_sources = len(statuses)
    ok_sources = sum(1 for s in statuses.values() if s == "ok")
    error_sources = sorted(error_sources | {s for s, st in statuses.items() if st == "error"})
    skipped_sources = sorted(s for s, st in statuses.items() if st == "skipped")
    pct_ok = (ok_sources / total_sources) if total_sources else 0.0

    decisive = DECISIVE_SOURCES.get(target_type, ())
    # "degraded" (es. dorking vuoto su motore fallback, ricerca nome
    # brasiliana parziale) non e' un esito utilizzabile: conta come
    # fonte decisiva mancante, quindi copertura insufficiente e
    # PULITO vietato, come error/skipped/assente.
    decisive_missing = [
        s
        for s in decisive
        if statuses.get(s) in ("error", "skipped", "degraded")
        or s not in statuses
    ]
    decisive_ok = [s for s in decisive if statuses.get(s) == "ok"]

    # Modalita' --fast: fonti saltate dichiarate in performance e/o
    # nelle ragioni di source_status (report vecchi inclusi). Il
    # verdetto fast non e' confrontabile con una scansione full.
    performance = _mapping(report.get("performance"))
    fast_skipped = {
        str(s) for s in (performance.get("skipped_sources") or []) if str(s)
    }
    raw_statuses = report.get("source_status")
    if isinstance(raw_statuses, Mapping):
        for source_id, detail in raw_statuses.items():
            if isinstance(detail, Mapping) and "--fast" in str(detail.get("reason") or ""):
                fast_skipped.add(str(source_id))
    fast_mode = performance.get("mode") == "fast" or bool(fast_skipped)
    decisive_finding_skipped = [
        s
        for s in DECISIVE_FINDING_SOURCES.get(target_type, ())
        if s in fast_skipped or (fast_mode and statuses.get(s) == "skipped")
    ]
    coverage_insufficient = bool(decisive_missing or decisive_finding_skipped)

    # ---- Decisione.
    if any(s["code"] == "ofac_match" for s in risk) or score >= THRESHOLD_HIGH:
        verdict = VERDICT_HIGH
    elif score >= THRESHOLD_SUSPECT:
        verdict = VERDICT_SUSPECT
    elif target_type == "person":
        verdict = VERDICT_VERIFY
    elif (
        not risk
        and not decisive_missing
        and not decisive_finding_skipped
        and len(clean_checks) >= MIN_CLEAN_CHECKS_FOR_CLEAN
        and pct_ok >= MIN_COVERAGE_PCT_FOR_CLEAN
        and (target_type != "domain" or _site_content_available(report, statuses))
    ):
        # PULITO richiede zero segnali di rischio: anche un solo segnale
        # (es. dominio a 1 carattere da un provider noto) impedisce il
        # PULITO — il verdetto scende a DA VERIFICARE con il segnale in
        # chiaro tra le ragioni, invece di un PULITO che elenca sospetti.
        verdict = VERDICT_CLEAN
    else:
        verdict = VERDICT_VERIFY

    insufficient = bool(decisive_finding_skipped) or (
        verdict == VERDICT_VERIFY
        and (score < THRESHOLD_SUSPECT or bool(decisive_missing))
    )

    # ---- Ragioni in chiaro (solo evidenze reali, mai dati inventati).
    reasons: list[str] = []
    for item in sorted(risk, key=lambda s: -s["points"]):
        reasons.append(item["reason"])
    for note in cap_notes:
        reasons.append(note)
    if verdict == VERDICT_CLEAN:
        for item in trust:
            reasons.append(f"pulito perche': {item['reason']}")
    if verdict == VERDICT_VERIFY:
        if risk:
            reasons.append(
                "il target non e' PULITO perche' restano segnali di rischio "
                "da verificare manualmente (vedi sopra)"
            )
        missing_txt = ""
        if decisive_missing:
            missing_txt = (
                "le fonti decisive non hanno restituito un esito utilizzabile: "
                + ", ".join(
                    f"{s} ({statuses.get(s, 'non eseguita')})"
                    for s in decisive_missing
                )
            )
        elif target_type == "person":
            missing_txt = (
                "un nominativo da solo non attribuisce un'identita': i risultati "
                "web possono appartenere a omonimi"
            )
        elif not clean_checks:
            missing_txt = (
                "nessun controllo decisivo ha restituito un esito pulito "
                "(le fonti utili sono in errore o non eseguite)"
            )
        if missing_txt:
            reasons.append(f"dati insufficienti perche': {missing_txt}")
        if blocked_sources:
            reasons.append(
                "errore/blocco separato dal verdetto: fonti bloccate o sfidate "
                f"da anti-bot ({', '.join(blocked_sources[:6])}): e' un errore di "
                "copertura, non un segnale di rischio e non prova di assenza"
            )
        if error_sources:
            n_err = len(error_sources)
            reasons.append(
                f"dati insufficienti perche': {n_err} "
                f"{'fonte' if n_err == 1 else 'fonti'} in errore "
                f"({', '.join(error_sources[:6])}"
                + (", ..." if n_err > 6 else "")
                + "): un errore non e' un esito negativo, ma riduce la copertura"
            )
        if not risk:
            reasons.append(
                "nessun segnale di rischio e' emerso dai dati raccolti — ma i dati "
                "sono parziali, quindi l'assenza di segnali non prova che il "
                "target sia pulito"
            )
    for note in uncertain:
        reasons.append(f"dato non affidabile in questo ambiente: {note}")
    # Finding di sito assenti: per un dominio significa che il sito non
    # e' stato raggiunto o che l'analisi del sito non e' stata eseguita
    # (di solito perche' non e' stato generato il PDF forense). E'
    # copertura insufficiente, non assenza di rischio: il verdetto non
    # tiene conto del contenuto del sito. Una lista vuota, invece,
    # significa che l'analisi e' stata eseguita e non ha trovato nulla.
    if target_type == "domain" and not _site_content_available(report, statuses):
        archived = _mapping(report.get("archived_homepage"))
        if archived.get("available") is True:
            reasons.append(
                "limite homepage: sito diretto non raggiunto; analisi su "
                f"snapshot archiviato {archived.get('source_label') or archived.get('source')} "
                f"del {archived.get('snapshot_date') or 'data n/d'} "
                f"({archived.get('age_label') or 'eta n/d'}), peso ridotto: "
                "non prova il contenuto attuale e impedisce un PULITO"
            )
        else:
            reasons.append(
                "copertura insufficiente: i finding di sito non sono disponibili "
                "(sito non raggiunto o analisi del sito non eseguita): il verdetto "
                "non tiene conto del contenuto del sito"
            )
    if fast_mode:
        skipped_txt = ", ".join(sorted(fast_skipped)) or "elenco in performance.skipped_sources"
        reasons.append(
            "modalita' --fast: fonti saltate dichiarate: "
            f"{skipped_txt}; verdetto non confrontabile con una scansione full"
        )
        if decisive_finding_skipped:
            reasons.append(
                "copertura insufficiente: fonti che possono produrre "
                "finding decisivi saltate in --fast: "
                + ", ".join(decisive_finding_skipped)
                + "; assenza di finding non prova assenza di rischio, "
                "usa una scansione full per il giudizio completo"
            )
    if verdict == VERDICT_SUSPECT and not risk:
        reasons.append("sospetto perche': punteggio di rischio sopra soglia")
    if verdict == VERDICT_HIGH and not risk:
        reasons.append("alto rischio perche': punteggio di rischio sopra soglia")

    return {
        "verdict": verdict,
        "score": score,
        "reasons": reasons,
        "signals": [
            {"code": s["code"], "points": s["points"], "detail": s["reason"]}
            for s in risk
        ],
        "clean_checks": clean_checks,
        "score_breakdown": {
            "punti_rischio": risk_points,
            "sconto_fiducia": trust_offset,
            "punteggio_finale": score,
            # Segnale per segnale: somma counted_points ==
            # punti_rischio; raw_points mostra il peso prima di
            # duplicati/cap, con motivo in duplicate_or_cap_reason.
            "finding_contributions": contributions,
            "formula": (
                f"punteggio = min(100, max(0, punti_rischio "
                f"{risk_points} - sconto_fiducia {trust_offset})) = {score}"
            ),
            "segnali_fiducia": [
                {"code": s["code"], "points": s["points"], "detail": s["reason"]}
                for s in trust
            ],
        },
        "coverage": {
            "total": total_sources,
            "ok": ok_sources,
            "error": len(error_sources),
            "skipped": len(skipped_sources),
            "pct_ok": round(pct_ok, 2),
            "decisive_ok": decisive_ok,
            "decisive_missing": decisive_missing,
            "scan_mode": "fast" if fast_mode else "full",
            "fast_skipped_sources": sorted(fast_skipped),
            "decisive_finding_sources_skipped": decisive_finding_skipped,
            "comparable_to_full": not fast_mode,
            "coverage_insufficient": coverage_insufficient,
            "source_outcomes": outcomes,
            "blocked_sources": blocked_sources,
            "error_is_not_risk": True,
        },
        "insufficient_data": insufficient,
    }


__all__ = [
    "DECISIVE_FINDING_SOURCES",
    "DECISIVE_SOURCES",
    "THRESHOLD_HIGH",
    "THRESHOLD_SUSPECT",
    "VERDICT_CLEAN",
    "VERDICT_HIGH",
    "VERDICT_SUSPECT",
    "VERDICT_VERIFY",
    "compute_verdict",
]
