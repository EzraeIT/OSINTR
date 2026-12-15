"""Traduzione centralizzata degli errori dei provider in italiano chiaro.

I messaggi grezzi delle API (inglese, codici, ``"status 403"``) non devono
finire nei JSON e nei PDF: qui vengono tradotti in italiano comprensibile,
con il dettaglio tecnico originale conservato separatamente (campo
``dettaglio_tecnico`` nei metadati dello stato della fonte).

Punto d'ingresso: :func:`translate_provider_error`. Collegata in
``osintr.sources._common.http_failure`` (per tutte le fonti che passano da
li') e nei punti specifici che costruiscono il messaggio a mano
(es. i messaggi specifici in ``osintr.sources.infrastructure``).
``osintr.sources.http_client.HttpClientAdapter`` traduce gia' gli errori
di rete/SSRF/proxy/DNS nel campo ``error`` della risposta (il testo
grezzo dell'eccezione resta in ``error_detail``), cosi' nemmeno le
sorgenti che leggono ``response.error`` direttamente (es. la catena AI)
mostrano inglese grezzo.

Regola: il testo grezzo non viene mai restituito tal quale nel messaggio
utente; ogni traduzione e' in italiano e, quando esiste, indica un
rimedio concreto (riprovare, controllare i crediti, rilanciare
``osintr --setup``).
"""

from __future__ import annotations

# Nomi visualizzati nei messaggi. La chiave e' il nome normalizzato del
# provider (minuscolo, come gli ``source_id`` usati nelle fonti).
PROVIDER_LABELS = {
    "censys": "Censys",
    "netlas": "Netlas",
    "shodan": "Shodan",
    "abuseipdb": "AbuseIPDB",
    "reputation": "AbuseIPDB",
    "intelx": "IntelligenceX",
    "intelligencex": "IntelligenceX",
    "intelligence_x": "IntelligenceX",
    "gemini": "Gemini",
    "gemini_analysis": "Gemini",
    "groq": "Groq",
    "openrouter": "OpenRouter",
    "etherscan": "Etherscan",
    "opencorporates": "OpenCorporates",
    "companies_house": "Companies House",
    "opensanctions": "OpenSanctions",
    "brasilapi": "BrasilAPI",
    "brasilapi_cnpj": "BrasilAPI / Minha Receita (CNPJ)",
    "minhareceita": "Minha Receita",
    "crtsh": "crt.sh",
    "certificate_transparency": "crt.sh",
    "nominatim": "Nominatim",
    "ofac": "OFAC",
    "wayback": "Wayback Machine",
    "duckduckgo": "DuckDuckGo",
    "bing": "Bing",
    "telegram": "Telegram",
    "github": "GitHub",
    "google": "Google",
    "abusech": "abuse.ch",
    "securitytrails": "SecurityTrails",
    "bscscan": "BscScan",
    "tronscan": "Tronscan",
    "mapillary": "Mapillary",
    "overpass": "Overpass / OpenStreetMap",
    "copernicus": "Copernicus Data Space",
    "bitcoin": "mempool.space (Bitcoin)",
    "gleif": "GLEIF LEI",
    "icij": "ICIJ Offshore Leaks",
    "ripestat": "RIPEstat",
    "hackertarget": "HackerTarget",
    "leakcheck": "LeakCheck",
    "hudsonrock": "Hudson Rock",
    "hunter": "Hunter.io",
    "arcticshift": "Arctic Shift (Reddit)",
    "opensky": "OpenSky (voli ADS-B)",
    "ais": "Open Waters AIS (navi)",
    "opencellid": "OpenCelliD",
    "kev": "CISA KEV / EPSS",
    "edgar": "SEC EDGAR",
    "statistics": "Eurostat / INE",
    "regulators": "Registri ESMA/CONSOB",
    "portugal_registry": "Registro societario portoghese (eInforma)",
}

# Fonti il cui errore HTTP passa da ``http_failure`` e va tradotto.
# Le altre fonti (crt.sh, Wayback, ecc.) tengono il messaggio esistente,
# che e' gia' in italiano o viene gestito nel punto specifico; fa
# eccezione l'errore di rete (nessuna risposta, status 0), che viene
# tradotto per tutte le fonti perche' il testo grezzo dell'eccezione
# (inglese) non deve uscire tal quale da nessuna parte.
KNOWN_PROVIDER_SOURCES = frozenset(
    {
        "censys",
        "netlas",
        "shodan",
        "abuseipdb",
        "reputation",
        "intelx",
        "intelligence_x",
        "gemini_analysis",
        "etherscan",
        "abusech",
        "securitytrails",
        "bscscan",
        "tronscan",
        "mapillary",
        "overpass",
        "copernicus",
        "bitcoin",
        "gleif",
        "icij",
        "ripestat",
        "hackertarget",
        "leakcheck",
        "hudsonrock",
        "hunter",
        "arcticshift",
        "opensky",
        "ais",
        "opencellid",
        "kev",
        "edgar",
        "statistics",
        "regulators",
        "portugal_registry",
    }
)

# --- Frammenti grezzi (inglese) riconosciuti nel testo dell'errore --------
# Servizio dismesso/ritirato dal provider (qualsiasi provider, non solo
# Censys). Controllato dopo i casi specifici per modello (un modello
# "no longer available to new users" non e' il servizio dismesso).
_DISMISSED_MARKERS = (
    "decommissioned",
    "decommission",
    "discontinued",
    "has been sunset",
    "sunsetted",
    "end of life",
    "end-of-life",
    "no longer available",
    "no longer supported",
    "service retired",
    "has been retired",
)

# Modello ritirato o non disponibile per la chiave in uso.
_MODEL_GONE_MARKERS = (
    "model_not_found",
    "model not found",
    "model_not_available",
    "no longer available to new users",
    "unknown model",
    "invalid model",
    "model is not supported",
    "model retired",
    "model has been retired",
)

# Crediti/quota esauriti (qualsiasi provider).
_CREDITS_MARKERS = (
    "credits_insufficient",
    "insufficient credits",
    "insufficient_quota",
    "insufficient quota",
    "quota exceeded",
    "quota_exceeded",
    "out of credits",
    "free credits",
    "credit balance",
    "credits exhausted",
    "credits esauriti",
    "billing",
    "payment required",
)


def _label(provider: str | None) -> str:
    if not provider:
        return "il sito"
    return PROVIDER_LABELS.get(str(provider).strip().lower(), str(provider).strip())


def _network_message(label: str, lower: str) -> str:
    """Messaggio italiano per un errore di rete (nessuna risposta).

    ``lower`` e' il testo grezzo in minuscolo: i frammenti inglesi
    dell'eccezione (``TimeoutError``, ``Connection refused``, ``gaierror``,
    ``SSLError``...) vengono riconosciuti qui e non escono mai tal quali.
    """

    # Blocco di sicurezza vero (guardia anti-SSRF): la destinazione
    # risolta non e' consentita. Prima del DNS: "DNS di X contiene una
    # destinazione non consentita" e' un blocco, non un errore di
    # risoluzione.
    if (
        "destinazione non consentita" in lower
        or "non consentit" in lower
        or "indirizzo dns non valido" in lower
    ):
        return (
            f"Richiesta a {label} bloccata dalle regole di sicurezza "
            "(destinazione non consentita): il controllo non e' stato "
            "eseguito. Se il target e' corretto, riprova piu' tardi."
        )
    # DNS: il nome non si risolve.
    if (
        "dns non riuscito" in lower
        or "name or service not known" in lower
        or "temporary failure in name resolution" in lower
        or "nodename nor servname" in lower
        or "name resolution" in lower
        or "getaddrinfo" in lower
        or "gaierror" in lower
        or "nessun indirizzo pubblico" in lower
    ):
        return (
            f"Il servizio {label} non è raggiungibile (errore DNS: il nome "
            "del servizio non si risolve): controlla la connessione e "
            "riprova più tardi."
        )
    # URL malformato (mai partito verso la rete).
    if (
        "url non valido" in lower
        or "host url mancante" in lower
        or "host o porta url non validi" in lower
    ):
        return (
            f"URL non valido per {label}: controlla l'indirizzo richiesto."
        )
    # Timeout: il servizio non ha risposto in tempo.
    if "timed out" in lower or "timeout" in lower or "timedout" in lower:
        return (
            f"Il servizio {label} non è raggiungibile: non ha risposto "
            "entro il tempo previsto (timeout di rete). Controlla la "
            "connessione e riprova più tardi."
        )
    # Connessione rifiutata dal servizio.
    if (
        "connection refused" in lower
        or "connessione rifiutata" in lower
        or "errno 111" in lower
        or "actively refused" in lower
    ):
        return (
            f"Connessione rifiutata da {label}: il servizio potrebbe essere "
            "spento o irraggiungibile al momento. Riprova più tardi."
        )
    # Connessione interrotta durante la richiesta.
    if (
        "connection reset" in lower
        or "reset by peer" in lower
        or "connection aborted" in lower
        or "broken pipe" in lower
    ):
        return (
            f"Connessione a {label} interrotta durante la richiesta: "
            "riprova più tardi."
        )
    # Proxy: il dispositivo passa da un proxy che blocca o richiede
    # autenticazione.
    if (
        "proxy" in lower
        or "407" in lower
        or "tunnel connection failed" in lower
    ):
        return (
            f"Errore del proxy durante la connessione a {label}: controlla "
            "le impostazioni proxy del dispositivo (o la variabile "
            "d'ambiente del proxy) e riprova."
        )
    # TLS/certificato.
    if (
        "ssl" in lower
        or "tls" in lower
        or "certificate" in lower
        or "handshake" in lower
        or "certificato" in lower
    ):
        return (
            f"Connessione sicura a {label} non riuscita (errore TLS o "
            "certificato non valido): il servizio potrebbe avere un "
            "certificato scaduto o non riconosciuto. Riprova più tardi."
        )
    # Redirect / altri blocchi di sicurezza.
    if (
        "security:" in lower
        or "limite redirect" in lower
        or "troppi redirect" in lower
        or "redirect loop" in lower
    ):
        return (
            f"Richiesta a {label} bloccata dalle regole di sicurezza "
            "(troppi redirect o destinazione non consentita): il controllo "
            "non e' stato eseguito. Riprova più tardi."
        )
    return (
        f"Il servizio {label} non è raggiungibile (rete o timeout): "
        "controlla la connessione e riprova più tardi."
    )


def translate_provider_error(
    provider: str | None, status: int | None, raw_message: str | None
) -> str:
    """Traduce un errore di provider in italiano comprensibile.

    ``provider`` e' il nome della fonte (es. ``"censys"``, ``"netlas"``),
    ``status`` lo status HTTP (``0`` o ``None`` = errore di rete, senza
    risposta), ``raw_message`` il testo grezzo ricevuto (puo' essere
    ``None``). Il testo grezzo non viene mai restituito tal quale: il
    dettaglio tecnico va conservato a parte dal chiamante (campo
    ``dettaglio_tecnico``).
    """

    label = _label(provider)
    name = str(provider or "").strip().lower()
    raw = (raw_message or "").strip()
    lower = raw.lower()
    code = int(status or 0)

    # --- Casi specifici per provider (hanno priorita' sullo status) --------
    # Censys: la risposta 403 della scansione ESEMPIO ("Censys Legacy Search was
    # decommissioned on September 30, 2026") arriva dall'endpoint Search v2
    # perche' il token/account e' legacy: il vecchio token non funziona piu'
    # su questo endpoint. Il rimedio e' rigenerare il token sulla nuova
    # piattaforma Censys (Personal Access Token) e reinserirlo con
    # ``osintr --setup``; con il piano gratuito della nuova piattaforma la
    # ricerca via API richiede pero' un piano a pagamento (Starter, con
    # organizzazione), quindi il messaggio lo dice e indica le alternative.
    if name == "censys" and (
        "legacy" in lower or "decommission" in lower or "dismesso" in lower
    ):
        return (
            "Il servizio Censys Legacy Search è stato dismesso il 30 settembre "
            "2026: il token e l'account usati finora non funzionano più su "
            "questo endpoint (Search v2). Rigenera il token sulla nuova "
            "piattaforma Censys (accounts.censys.io → Impostazioni → Personal "
            "Access Tokens) e reinseriscilo con «osintr --setup». Attenzione: "
            "con il piano gratuito della nuova piattaforma la ricerca via API "
            "richiede un piano a pagamento (Starter, con organizzazione); se "
            "non hai un piano a pagamento, usa Shodan o Netlas come "
            "alternative per le porte e i servizi esposti."
        )
    if name == "netlas" and (code == 429 or "quota" in lower):
        return (
            "Quota Netlas esaurita: il piano Community gratuito permette "
            "50 richieste al giorno. Riprova domani oppure passa a un "
            "piano a pagamento su app.netlas.io; la scansione continua "
            "senza questi dati."
        )

    # --- Modello ritirato / non disponibile (prima del "servizio dismesso":
    # "no longer available to new users" riguarda il modello, non il
    # servizio) -------------------------------------------------------------
    if any(marker in lower for marker in _MODEL_GONE_MARKERS) or (
        "model" in lower
        and (
            "not found" in lower
            or "does not exist" in lower
            or "retired" in lower
            or "discontinued" in lower
        )
    ):
        return (
            f"Il modello richiesto non è più disponibile su {label} (nome "
            "ritirato o non abilitato per la tua chiave): controlla i nomi "
            "dei modelli configurati e aggiornali con quelli supportati "
            "dal provider."
        )

    # --- Servizio dismesso (qualsiasi provider) -----------------------------
    if any(marker in lower for marker in _DISMISSED_MARKERS):
        return (
            f"Il servizio {label} è stato dismesso dal provider: questa "
            "fonte non è più disponibile. Controlla la documentazione del "
            "provider per la fonte sostitutiva."
        )

    # --- Crediti / quota esauriti (qualsiasi provider) ----------------------
    if any(marker in lower for marker in _CREDITS_MARKERS):
        code_suffix = f" ({code})" if code else ""
        if "daily" in lower or "giornalier" in lower:
            return (
                f"Quota giornaliera esaurita su {label}{code_suffix}: il limite "
                "gratuito di oggi è terminato. Riprova domani oppure passa a "
                "un piano a pagamento sul sito del provider."
            )
        return (
            f"Crediti o quota esauriti su {label}{code_suffix}: il piano "
            "gratuito è terminato. Ricarica i crediti o passa a un piano a "
            "pagamento sul sito del provider, oppure disattiva il provider: "
            "la scansione continua senza questi dati."
        )

    # --- Errori di rete: nessuna risposta dal servizio ----------------------
    if code == 0:
        return _network_message(label, lower)

    # --- Status HTTP ---------------------------------------------------------
    if code == 400:
        return (
            f"Richiesta rifiutata da {label} (400): i parametri inviati non "
            "sono validi o il target non è nel formato atteso. Controlla il "
            "target e riprova."
        )
    if code == 401:
        return (
            f"Chiave API non valida o scaduta per {label} (401): verifica la "
            "chiave con il comando «osintr --check-keys» e, se serve, "
            "reinseriscila con «osintr --setup»."
        )
    if code == 403:
        return (
            f"Accesso negato da {label} (403): la chiave è stata letta ma il "
            "piano non include questa funzione, oppure l'account non ha i "
            "permessi. Controlla il piano sul sito del provider."
        )
    if code == 404:
        return (
            f"{label} non ha trovato la risorsa richiesta (404): non è un "
            "errore del servizio, significa solo che non ci sono dati per "
            "questo target."
        )
    if code == 407:
        return (
            f"Autenticazione del proxy richiesta per raggiungere {label} "
            "(407): controlla le impostazioni proxy del dispositivo e "
            "riprova."
        )
    if code == 429:
        if "daily" in lower or "giornalier" in lower:
            return (
                f"Quota giornaliera esaurita su {label} (429): il limite "
                "gratuito di oggi è terminato. Riprova domani oppure passa "
                "a un piano a pagamento sul sito del provider."
            )
        if "quota" in lower:
            return (
                f"Quota esaurita su {label} (429): il limite di richieste è "
                "terminato. Aspetta qualche minuto e riprova; se succede "
                "spesso, riduci la frequenza delle scansioni."
            )
        return (
            f"Limite di richieste raggiunto su {label} (429, rate limit): "
            "aspetta qualche minuto e riprova; se succede spesso, riduci la "
            "frequenza delle scansioni."
        )
    if code == 402:
        return (
            f"Pagamento richiesto da {label} (402): i crediti o il piano "
            "gratuito sono esauriti. Ricarica il piano oppure disattiva il "
            "provider."
        )
    if code == 502:
        return (
            f"Errore temporaneo del servizio {label} (502, gateway): il "
            "servizio non ha risposto in tempo. Riprova tra qualche minuto."
        )
    if code == 503:
        return (
            f"Errore temporaneo del servizio {label} (503, servizio non "
            "disponibile): sovraccarico o manutenzione in corso. Riprova "
            "tra qualche minuto."
        )
    if code == 504:
        return (
            f"Errore temporaneo del servizio {label} (504, timeout del "
            "gateway): il servizio ha impiegato troppo tempo a rispondere. "
            "Riprova tra qualche minuto."
        )
    if 500 <= code < 600:
        return (
            f"Errore temporaneo del servizio {label} ({code}): il problema è "
            "del provider, non dei tuoi dati. Riprova tra qualche minuto."
        )
    if code:
        return (
            f"Errore imprevisto di {label} (HTTP {code}): riprova più tardi; "
            "il dettaglio tecnico è salvato in «dettaglio_tecnico»."
        )
    return (
        f"Errore imprevisto di {label}: riprova più tardi; il dettaglio "
        "tecnico è salvato in «dettaglio_tecnico»."
    )
