"""Doctor live opt-in delle fonti (parte C, v0.17.1).

Questo modulo NON viene eseguito dal doctor normale e non tocca la rete
finche' la CLI (o un test) non chiama esplicitamente
:func:`run_live_doctor`.  Serve a rispondere, prima di una scansione, a
una domanda diversa da ``osintr --doctor`` (che controlla ambiente,
chiavi presenti e raggiungibilita' TCP): *le fonti rispondono davvero,
con la chiave configurata, senza essere bloccate o in rate-limit?*

Regole di sicurezza e di cortesia verso i provider:

* probe ``harmless``: una sola richiesta di lettura per fonte, su target
  pubblici di esempio (``example.com``, ``8.8.8.8``, indirizzi zero) o
  endpoint di stato/elenco modelli.  Nessuna generazione AI, nessuna
  scansione urlscan avviata, nessun job, nessuna scrittura.  Alcune API
  di sola lettura accettano solo POST (abuse.ch, IntelligenceX,
  OpenSanctions, ICIJ): in quel caso il payload e' fisso e di esempio.
* timeout brevi (default 4 s, mai oltre 10 s), concorrenza prudente
  (default 3, massimo 4, richieste allo stesso host serializzate) e
  nessun retry: un doctor non deve consumare quota ne' martellare.
* cache dei risultati con TTL (in memoria; su file solo se la CLI passa
  ``cache_path``): ripetere il doctor entro il TTL non rifa' le
  richieste.  In cache finiscono solo stato e messaggi, mai chiavi,
  mai corpi di risposta, mai URL con query.
* i valori delle chiavi non compaiono mai in risultati, stampa, log o
  cache: si cita solo il *nome* della variabile (``ABUSEIPDB_API_KEY``).
  Del corpo si riportano solo content-type e snippet breve redatto;
  HTTP 200 con JSON valido e' ok anche se i dati contengono parole
  come cloudflare/captcha: anti-bot solo con marker HTML reali.
* provider a pagamento scelti fuori (Censys, SecurityTrails,
  OpenCorporates), Instagram disabilitato per scelta e BNB Chain fuori
  dal piano gratuito Etherscan sono dichiarati ``excluded``: non sono
  "mancanti" e non contano come errori.  Vengono sondati solo se la CLI
  chiede esplicitamente ``include_paid=True`` *e* una chiave e'
  configurata (Instagram resta comunque senza probe: niente cookie).

Classificazione di ogni fonte (``SourceHealth.state``):

``ok``             risponde e la chiave (se serve) e' accettata;
``degraded``       risponde male/lento/5xx/timeout: riprovare piu' tardi;
``blocked``        rete/DNS/proxy/WAF/captcha impediscono la richiesta;
``auth``           chiave rifiutata, piano senza accesso o crediti finiti;
``rate_limit``     quota o frequenza superata (429 o marcatori nel corpo);
``not_configured`` chiave gratuita assente: fonte saltata, nessuna chiamata;
``excluded``       a pagamento/disabilitata per scelta: non e' un problema.

API per la CLI (vedi anche il rapporto di consegna):

>>> report = run_live_doctor(runtime)                 # opt-in, rete vera
>>> report = run_live_doctor(runtime, source_ids=["crtsh", "virustotal"])
>>> code = print_live_doctor_report(report)           # stampa in italiano
>>> payload = report.to_dict()                        # JSON senza segreti
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import math
import tempfile
import html
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TextIO

from .config import DISABLED_BY_CHOICE
from .ports.http import HttpClient

__all__ = [
    "ACCESS_FREE",
    "ACCESS_FREE_KEY",
    "ACCESS_OPTIONAL_KEY",
    "ACCESS_PAID",
    "ACCESS_DISABLED",
    "ACCESS_ACCOUNT",
    "STATE_OK",
    "STATE_DEGRADED",
    "STATE_BLOCKED",
    "STATE_AUTH",
    "STATE_RATE_LIMIT",
    "STATE_NOT_CONFIGURED",
    "STATE_EXCLUDED",
    "ALL_STATES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WORKERS",
    "MAX_WORKERS",
    "ProbeSpec",
    "SourceHealth",
    "DoctorLiveReport",
    "HealthCache",
    "SOURCE_CATALOG",
    "get_catalog",
    "catalog_by_id",
    "classify_response",
    "run_live_doctor",
    "run_doctor_live",
    "probe_source_health",
    "print_live_doctor_report",
    "clear_default_cache",
]

# --- Accesso alle fonti ---------------------------------------------------
ACCESS_FREE = "free"  # nessuna chiave
ACCESS_FREE_KEY = "free_key"  # chiave gratuita obbligatoria
ACCESS_OPTIONAL_KEY = "optional_key"  # funziona senza, meglio con chiave
ACCESS_PAID = "paid"  # a pagamento: escluso salvo richiesta esplicita
ACCESS_DISABLED = "disabled_by_choice"  # spento per scelta dell'utente
ACCESS_ACCOUNT = "account"  # account gratuito, credenziali solo da ambiente

# --- Stati ----------------------------------------------------------------
STATE_OK = "ok"
STATE_DEGRADED = "degraded"
STATE_BLOCKED = "blocked"
STATE_AUTH = "auth"
STATE_RATE_LIMIT = "rate_limit"
STATE_NOT_CONFIGURED = "not_configured"
STATE_EXCLUDED = "excluded"
ALL_STATES = (
    STATE_OK,
    STATE_DEGRADED,
    STATE_BLOCKED,
    STATE_AUTH,
    STATE_RATE_LIMIT,
    STATE_NOT_CONFIGURED,
    STATE_EXCLUDED,
)

DEFAULT_TIMEOUT_SECONDS = 4.0
MAX_TIMEOUT_SECONDS = 10.0
DEFAULT_WORKERS = 3
MAX_WORKERS = 4
DEFAULT_CACHE_TTL_SECONDS = 900  # 15 minuti per un esito ok

_STATE_LABELS_IT = {
    STATE_OK: "OK",
    STATE_DEGRADED: "DEGRADATA",
    STATE_BLOCKED: "BLOCCATA",
    STATE_AUTH: "CHIAVE/ACCESSO",
    STATE_RATE_LIMIT: "RATE-LIMIT",
    STATE_NOT_CONFIGURED: "NON CONFIGURATA",
    STATE_EXCLUDED: "ESCLUSA (non mancante)",
}
_ACCESS_LABELS_IT = {
    ACCESS_FREE: "gratuita senza chiave",
    ACCESS_FREE_KEY: "chiave gratuita",
    ACCESS_OPTIONAL_KEY: "chiave facoltativa",
    ACCESS_PAID: "a pagamento",
    ACCESS_DISABLED: "disabilitata per scelta",
    ACCESS_ACCOUNT: "account gratuito (credenziali da ambiente)",
}


@dataclass(frozen=True)
class ProbeSpec:
    """Descrizione di una fonte e della sua probe harmless.

    ``url``/``params``/``payload`` sono template fissi con target di
    esempio: non contengono mai la chiave.  La chiave, quando serve,
    viene aggiunta al volo secondo ``auth_header``/``auth_query``/
    ``auth_basic`` e non viene salvata da nessuna parte.
    """

    source_id: str
    label: str
    access: str
    url: str = ""
    key_env: str | None = None
    method: str = "GET"
    params: tuple[tuple[str, str], ...] = ()
    payload: tuple[tuple[str, Any], ...] = ()
    payload_form: bool = False
    auth_header: str | None = None
    auth_prefix: str = ""
    auth_extra_headers: tuple[str, ...] = ()
    auth_query: str | None = None
    auth_basic: bool = False
    headers: tuple[tuple[str, str], ...] = ()
    expect_json: bool = True
    ok_statuses: tuple[int, ...] = ()
    timeout_seconds: float | None = None
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS
    quota_note: str = ""
    note: str = ""
    excluded_reason: str = ""

    @property
    def host(self) -> str:
        return (urllib.parse.urlsplit(self.url).hostname or "").lower()

    @property
    def probeable(self) -> bool:
        return bool(self.url)

    @property
    def requires_key(self) -> bool:
        return self.access in (ACCESS_FREE_KEY, ACCESS_PAID)

    def public_dict(self) -> dict[str, Any]:
        """Vista sicura per CLI/docs: niente query, niente segreti."""
        parts = urllib.parse.urlsplit(self.url)
        endpoint = (
            f"{parts.scheme}://{parts.netloc}{parts.path}" if self.url else ""
        )
        return {
            "source_id": self.source_id,
            "label": self.label,
            "access": self.access,
            "access_it": _ACCESS_LABELS_IT.get(self.access, self.access),
            "key_env": self.key_env,
            "method": self.method if self.probeable else None,
            "endpoint": endpoint or None,
            "quota_note": self.quota_note,
            "note": self.note,
            "excluded_reason": self.excluded_reason,
        }


def _spec(**kwargs: Any) -> ProbeSpec:
    return ProbeSpec(**kwargs)


# Target di esempio: example.com / 8.8.8.8 / indirizzo zero sono pubblici
# e riservati o notissimi; nessuna probe riguarda una persona reale.
SOURCE_CATALOG: tuple[ProbeSpec, ...] = (
    # --- AI: elenco modelli, nessuna generazione, nessuna quota di chat ---
    _spec(
        source_id="gemini", label="Gemini (Google AI)", access=ACCESS_FREE_KEY,
        key_env="GOOGLE_API_KEY",
        url="https://generativelanguage.googleapis.com/v1beta/models",
        auth_header="x-goog-api-key",
        quota_note="elenco modelli: non consuma generazione",
    ),
    _spec(
        source_id="groq", label="Groq", access=ACCESS_FREE_KEY,
        key_env="GROQ_API_KEY", url="https://api.groq.com/openai/v1/models",
        auth_header="Authorization", auth_prefix="Bearer ",
        quota_note="elenco modelli: non consuma generazione",
    ),
    _spec(
        source_id="openrouter", label="OpenRouter", access=ACCESS_FREE_KEY,
        key_env="OPENROUTER_API_KEY",
        url="https://openrouter.ai/api/v1/auth/key",
        auth_header="Authorization", auth_prefix="Bearer ",
        quota_note="info chiave: non consuma generazione ne' crediti",
    ),
    # --- Chiave gratuita obbligatoria -------------------------------------
    _spec(
        source_id="abuseipdb", label="AbuseIPDB", access=ACCESS_FREE_KEY,
        key_env="ABUSEIPDB_API_KEY",
        url="https://api.abuseipdb.com/api/v2/check",
        params=(("ipAddress", "8.8.8.8"), ("maxAgeInDays", "90")),
        auth_header="Key", quota_note="consuma 1 controllo della quota giornaliera",
    ),
    _spec(
        source_id="intelx", label="IntelligenceX", access=ACCESS_FREE_KEY,
        key_env="INTELX_API_KEY",
        url="https://free.intelx.io/intelligent/search", method="POST",
        payload=(("term", "example.com"), ("maxresults", 1), ("media", 0),
                 ("sort", 2), ("terminate", ())),
        auth_header="x-key",
        quota_note="avvia 1 ricerca di esempio (sola lettura, tier gratuito)",
        note="l'API di ricerca accetta solo POST: payload fisso su example.com",
    ),
    _spec(
        source_id="etherscan", label="Etherscan (Ethereum)", access=ACCESS_FREE_KEY,
        key_env="ETHERSCAN_API_KEY", url="https://api.etherscan.io/v2/api",
        params=(("chainid", "1"), ("module", "account"), ("action", "balance"),
                ("address", "0x0000000000000000000000000000000000000000"),
                ("tag", "latest")),
        auth_query="apikey",
        quota_note="1 chiamata API",
        note="BNB Chain (chainid 56) e' fuori dal piano gratuito: esclusa, "
             "non e' una chiave mancante",
    ),
    _spec(
        source_id="trade_gov", label="Trade.gov CSL (sanzioni)",
        access=ACCESS_FREE_KEY, key_env="TRADE_GOV_API_KEY",
        url="https://data.trade.gov/consolidated_screening_list/v1/search",
        params=(("name", "example"), ("fuzzy_name", "true"), ("size", "1")),
        auth_header="subscription-key",
        auth_extra_headers=("Ocp-Apim-Subscription-Key",),
        quota_note="1 ricerca di esempio",
        note="serve la sottoscrizione alla CSL API, non solo l'account",
    ),
    _spec(
        source_id="netlas", label="Netlas", access=ACCESS_FREE_KEY,
        key_env="NETLAS_API_KEY", url="https://app.netlas.io/api/host/8.8.8.8/",
        auth_header="Authorization", auth_prefix="Bearer ",
        quota_note="consuma 1 delle 50 richieste/giorno Community",
    ),
    _spec(
        source_id="shodan", label="Shodan", access=ACCESS_FREE_KEY,
        key_env="SHODAN_API_KEY", url="https://api.shodan.io/api-info",
        auth_query="key",
        quota_note="info account: non consuma crediti di ricerca host",
    ),
    _spec(
        source_id="virustotal", label="VirusTotal", access=ACCESS_FREE_KEY,
        key_env="VIRUSTOTAL_API_KEY",
        url="https://www.virustotal.com/api/v3/domains/example.com",
        auth_header="x-apikey",
        quota_note="1 delle 500 richieste/giorno (max 4/minuto)",
    ),
    _spec(
        source_id="otx", label="AlienVault OTX", access=ACCESS_FREE_KEY,
        key_env="OTX_API_KEY",
        url="https://otx.alienvault.com/api/v1/indicators/domain/example.com/general",
        auth_header="X-OTX-API-KEY", quota_note="1 richiesta API",
    ),
    _spec(
        source_id="abusech", label="abuse.ch (URLhaus/ThreatFox)",
        access=ACCESS_FREE_KEY, key_env="ABUSECH_API_KEY",
        url="https://threatfox-api.abuse.ch/api/v1/", method="POST",
        payload=(("query", "search_ioc"), ("search_term", "example.com")),
        auth_header="Auth-Key", quota_note="1 lookup di esempio",
        note="ThreatFox accetta solo POST: payload fisso su example.com",
    ),
    _spec(
        source_id="tronscan", label="Tronscan", access=ACCESS_FREE_KEY,
        key_env="TRONSCAN_API_KEY",
        url="https://apilist.tronscanapi.com/api/account",
        params=(("address", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"),),
        auth_header="TRON-PRO-API-KEY", quota_note="1 lettura account pubblico",
    ),
    _spec(
        source_id="mapillary", label="Mapillary", access=ACCESS_FREE_KEY,
        key_env="MAPILLARY_API_KEY", url="https://graph.mapillary.com/images",
        params=(("fields", "id"), ("bbox", "12.4960,41.9020,12.4970,41.9030"),
                ("limit", "1")),
        auth_query="access_token", quota_note="1 ricerca immagini (limit 1)",
    ),
    _spec(
        source_id="hunter", label="Hunter.io", access=ACCESS_FREE_KEY,
        key_env="HUNTER_API_KEY", url="https://api.hunter.io/v2/domain-search",
        params=(("domain", "example.com"), ("limit", "1")),
        auth_header="X-API-Key",
        quota_note="puo' consumare 1 credito della piccola quota mensile",
    ),
    _spec(
        source_id="opencellid", label="OpenCelliD", access=ACCESS_FREE_KEY,
        key_env="OPENCELLID_API_KEY", url="https://opencellid.org/cell/get",
        params=(("mcc", "222"), ("mnc", "1"), ("lac", "1"), ("cellid", "1"),
                ("format", "json")),
        auth_query="key", quota_note="1 lettura cella di esempio",
        note="cella inesistente = risposta valida: prova chiave e servizio",
    ),
    _spec(
        source_id="companies_house", label="Companies House (GB)",
        access=ACCESS_FREE_KEY, key_env="COMPANIES_HOUSE_KEY",
        url="https://api.company-information.service.gov.uk/search/companies",
        params=(("q", "example"), ("items_per_page", "1")),
        auth_basic=True, quota_note="1 ricerca di esempio",
    ),
    _spec(
        source_id="opensanctions", label="OpenSanctions", access=ACCESS_FREE_KEY,
        key_env="OPENSANCTIONS_API_KEY",
        url="https://api.opensanctions.org/match/default", method="POST",
        payload=(("queries", {"q1": {"schema": "Company",
                                      "properties": {"name": ["Example"]}}}),),
        auth_header="Authorization", auth_prefix="ApiKey ",
        quota_note="1 match di esempio",
        note="l'API match accetta solo POST: payload fisso, sola lettura",
    ),
    # --- Chiave facoltativa: probe anche senza -----------------------------
    _spec(
        source_id="urlscan", label="urlscan.io (ricerca)",
        access=ACCESS_OPTIONAL_KEY, key_env="URLSCAN_API_KEY",
        url="https://urlscan.io/api/v1/search/",
        params=(("q", "domain:example.com"), ("size", "1")),
        auth_header="API-Key",
        quota_note="solo ricerca: nessuna scansione avviata",
        note="senza chiave la ricerca resta possibile con limiti piu' bassi",
    ),
    _spec(
        source_id="greynoise", label="GreyNoise Community",
        access=ACCESS_OPTIONAL_KEY, key_env="GREYNOISE_API_KEY",
        url="https://api.greynoise.io/v3/community/8.8.8.8",
        auth_header="key", ok_statuses=(404,),
        quota_note="1 lookup; senza chiave circa 10 ricerche/giorno",
        note="404 = IP non osservato: risposta valida del servizio",
    ),
    # --- A pagamento / disabilitate: escluse, non mancanti -----------------
    _spec(
        source_id="censys", label="Censys", access=ACCESS_PAID,
        key_env="CENSYS_API_TOKEN",
        url="https://search.censys.io/api/v2/hosts/8.8.8.8",
        auth_header="Authorization", auth_prefix="Bearer ",
        excluded_reason="provider a pagamento: lasciato fuori per scelta, "
                        "non e' una chiave mancante",
    ),
    _spec(
        source_id="securitytrails", label="SecurityTrails", access=ACCESS_PAID,
        key_env="SECURITYTRAILS_API_KEY",
        url="https://api.securitytrails.com/v1/domain/example.com/subdomains",
        auth_header="APIKEY",
        excluded_reason="provider a pagamento (verificato): lasciato fuori "
                        "per scelta, non e' una chiave mancante",
    ),
    _spec(
        source_id="opencorporates", label="OpenCorporates", access=ACCESS_PAID,
        key_env="OPENCORPORATES_API_KEY",
        url="https://api.opencorporates.com/v0.4/companies/search",
        params=(("q", "example"),), auth_query="api_token",
        excluded_reason="API a pagamento: lasciata fuori per scelta, "
                        "non e' una chiave mancante",
    ),
    _spec(
        source_id="instagram", label="Instagram (Toutatis)",
        access=ACCESS_DISABLED, key_env="INSTAGRAM_SESSION_ID",
        excluded_reason="disabilitato per scelta dell'utente: il cookie "
                        "sessionid non viene fornito, modulo spento e "
                        "nessuna probe",
    ),
    # --- Account gratuito: catalogo pubblico, credenziali non provate ------
    _spec(
        source_id="copernicus", label="Copernicus Data Space (catalogo)",
        access=ACCESS_ACCOUNT,
        url="https://catalogue.dataspace.copernicus.eu/odata/v1/Products",
        params=(("$top", "1"),),
        quota_note="1 lettura catalogo (metadati pubblici)",
        note="prova solo il catalogo pubblico; download e credenziali "
             "COPERNICUS_USERNAME/PASSWORD non vengono provati qui",
    ),
    _spec(
        source_id="egms", label="EGMS Copernicus (Explorer)",
        access=ACCESS_ACCOUNT, url="https://egms.land.copernicus.eu/",
        expect_json=False,
        note="Explorer pubblico; i dati puntuali richiedono EU Login e "
             "CSV: non provati qui, non e' una mancanza",
    ),
    _spec(
        source_id="hyp3", label="ASF HyP3 / Earthdata", access=ACCESS_ACCOUNT,
        url="https://hyp3-api.asf.alaska.edu/", expect_json=False,
        note="prova solo la raggiungibilita' API; nessun job avviato e "
             "credenziali Earthdata non provate qui",
    ),
    # --- Gratuite senza chiave ---------------------------------------------
    _spec(source_id="crtsh", label="crt.sh (certificati)", access=ACCESS_FREE,
          url="https://crt.sh/", params=(("q", "example.com"),
                                         ("output", "json")),
          timeout_seconds=8.0, cache_ttl_seconds=3600,
          quota_note="1 query; crt.sh e' spesso lento"),
    _spec(source_id="rdap", label="RDAP (domini)", access=ACCESS_FREE,
          url="https://rdap.org/domain/example.com"),
    _spec(source_id="shodan_internetdb", label="Shodan InternetDB",
          access=ACCESS_FREE, url="https://internetdb.shodan.io/8.8.8.8",
          ok_statuses=(404,), note="404 = nessun dato recente: risposta valida"),
    _spec(source_id="doh", label="DNS-over-HTTPS (Google)", access=ACCESS_FREE,
          url="https://dns.google/resolve",
          params=(("name", "example.com"), ("type", "A"))),
    _spec(source_id="duckduckgo", label="DuckDuckGo (HTML)", access=ACCESS_FREE,
          url="https://html.duckduckgo.com/html/",
          params=(("q", "example"),), expect_json=False,
          note="motore di ricerca pubblico: puo' rispondere con captcha "
               "da reti condivise (stato blocked, non un guasto di osintr)"),
    _spec(source_id="wayback", label="Wayback Machine", access=ACCESS_FREE,
          url="https://archive.org/wayback/available",
          params=(("url", "example.com"),)),
    _spec(source_id="commoncrawl", label="Common Crawl", access=ACCESS_FREE,
          url="https://index.commoncrawl.org/collinfo.json",
          cache_ttl_seconds=3600),
    _spec(source_id="brasilapi", label="BrasilAPI (CNPJ)", access=ACCESS_FREE,
          url="https://brasilapi.com.br/api/cnpj/v1/00000000000191",
          cache_ttl_seconds=3600),
    _spec(source_id="minhareceita", label="Minha Receita (CNPJ)",
          access=ACCESS_FREE, url="https://minhareceita.org/00000000000191",
          cache_ttl_seconds=3600),
    _spec(source_id="gleif", label="GLEIF LEI", access=ACCESS_FREE,
          url="https://api.gleif.org/api/v1/lei-records",
          params=(("page[size]", "1"),)),
    _spec(source_id="ripestat", label="RIPEstat", access=ACCESS_FREE,
          url="https://stat.ripe.net/data/network-info/data.json",
          params=(("resource", "8.8.8.8"),)),
    _spec(source_id="hackertarget", label="HackerTarget", access=ACCESS_FREE,
          url="https://api.hackertarget.com/dnslookup/",
          params=(("q", "example.com"),), expect_json=False,
          quota_note="quota gratuita giornaliera per IP"),
    _spec(source_id="leakcheck", label="LeakCheck (pubblico)",
          access=ACCESS_FREE, url="https://leakcheck.io/api/public",
          params=(("check", "example@example.com"),)),
    _spec(source_id="hudsonrock", label="Hudson Rock Cavalier",
          access=ACCESS_FREE,
          url="https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
              "search-by-email",
          params=(("email", "example@example.com"),)),
    _spec(source_id="arcticshift", label="Arctic Shift (Reddit)",
          access=ACCESS_FREE,
          url="https://arctic-shift.photon-reddit.com/api/posts/search",
          params=(("author", "example"), ("limit", "1"))),
    _spec(source_id="opensky", label="OpenSky (voli)", access=ACCESS_FREE,
          url="https://opensky-network.org/api/states/all",
          params=(("lamin", "41.8"), ("lomin", "12.4"), ("lamax", "42.0"),
                  ("lomax", "12.6")),
          quota_note="1 lettura stati in un riquadro piccolo"),
    _spec(source_id="ais", label="Open Waters AIS (navi)", access=ACCESS_FREE,
          url="https://ais.openwaters.io/v1/vessels",
          params=(("bbox", "41.8,12.4,42.0,12.6"),),
          headers=(("User-Agent", "osintr doctor-live (controllo fonti)"),),
          quota_note="1 lettura in un riquadro piccolo"),
    _spec(source_id="epss", label="FIRST EPSS / CISA KEV", access=ACCESS_FREE,
          url="https://api.first.org/data/v1/epss",
          params=(("cve", "CVE-2021-44228"),),
          note="prova EPSS; il catalogo KEV completo non viene scaricato "
               "per un controllo di salute"),
    _spec(source_id="nvd", label="NVD (CVE)", access=ACCESS_FREE,
          url="https://services.nvd.nist.gov/rest/json/cves/2.0",
          params=(("cveId", "CVE-2021-44228"), ("resultsPerPage", "1")),
          quota_note="senza chiave limiti bassi; nessuna chiave richiesta "
                     "dalla configurazione attuale"),
    _spec(source_id="edgar", label="SEC EDGAR", access=ACCESS_FREE,
          url="https://data.sec.gov/submissions/CIK0000320193.json",
          headers=(("User-Agent", "osintr doctor-live (controllo fonti)"),),
          cache_ttl_seconds=3600),
    _spec(source_id="icij", label="ICIJ Offshore Leaks", access=ACCESS_FREE,
          url="https://offshoreleaks.icij.org/api/v1/reconcile",
          method="POST",
          payload=(("queries", {"q0": {"query": "Example"}}),),
          note="reconcile accetta solo POST: payload fisso, sola lettura"),
    _spec(source_id="nominatim", label="Nominatim (OpenStreetMap)",
          access=ACCESS_FREE,
          url="https://nominatim.openstreetmap.org/search",
          params=(("q", "Roma"), ("format", "json"), ("limit", "1")),
          headers=(("User-Agent", "osintr doctor-live (controllo fonti)"),),
          quota_note="1 geocodifica; policy OSM: max 1 richiesta/secondo"),
    _spec(source_id="overpass", label="Overpass (OpenStreetMap)",
          access=ACCESS_FREE, url="https://overpass-api.de/api/status",
          expect_json=False, note="endpoint di stato, nessuna query pesante"),
    _spec(source_id="mempool", label="mempool.space (Bitcoin)",
          access=ACCESS_FREE,
          url="https://mempool.space/api/blocks/tip/height",
          expect_json=False),
    _spec(source_id="xposedornot", label="XposedOrNot", access=ACCESS_FREE,
          url="https://api.xposedornot.com/v1/check-email/example@example.com"),
    _spec(source_id="github", label="GitHub API", access=ACCESS_FREE,
          url="https://api.github.com/zen", expect_json=False,
          quota_note="senza token limite basso per IP"),
)


def get_catalog() -> tuple[ProbeSpec, ...]:
    """Catalogo completo delle fonti note (nessuna rete)."""
    return SOURCE_CATALOG


def catalog_by_id() -> dict[str, ProbeSpec]:
    return {spec.source_id: spec for spec in SOURCE_CATALOG}


@dataclass(frozen=True)
class SourceHealth:
    """Esito del controllo live di una fonte (mai segreti, mai corpi)."""

    source_id: str
    label: str
    access: str
    state: str
    detail_it: str
    remedy_it: str = ""
    key_env: str | None = None
    key_configured: bool | None = None
    http_status: int | None = None
    latency_ms: int | None = None
    cached: bool = False
    checked_at: float | None = None
    retry_after_seconds: int | None = None
    quota_note: str = ""
    content_type: str = ""
    body_snippet: str = ""

    @property
    def ok(self) -> bool:
        return self.state == STATE_OK

    @property
    def excluded(self) -> bool:
        return self.state == STATE_EXCLUDED

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "label": self.label,
            "access": self.access,
            "state": self.state,
            "detail_it": self.detail_it,
            "remedy_it": self.remedy_it,
            "key_env": self.key_env,
            "key_configured": self.key_configured,
            "http_status": self.http_status,
            "latency_ms": self.latency_ms,
            "cached": self.cached,
            "checked_at": self.checked_at,
            "retry_after_seconds": self.retry_after_seconds,
            "quota_note": self.quota_note,
            "content_type": self.content_type,
            "body_snippet": self.body_snippet,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SourceHealth":
        known = {name for name in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass(frozen=True)
class DoctorLiveReport:
    """Rapporto completo: risultati nell'ordine del catalogo."""

    results: tuple[SourceHealth, ...]
    generated_at: float
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    workers: int = DEFAULT_WORKERS

    def by_id(self) -> dict[str, SourceHealth]:
        return {item.source_id: item for item in self.results}

    def summary(self) -> dict[str, int]:
        counts = {state: 0 for state in ALL_STATES}
        for item in self.results:
            counts[item.state] = counts.get(item.state, 0) + 1
        counts["total"] = len(self.results)
        counts["cached"] = sum(1 for item in self.results if item.cached)
        return counts

    @property
    def has_failures(self) -> bool:
        """True se una fonte utilizzabile e' auth/blocked (non excluded)."""
        return any(
            item.state in (STATE_AUTH, STATE_BLOCKED) for item in self.results
        )

    def exit_code(self, *, strict: bool = False) -> int:
        """0/1 per la CLI.

        Default: 1 solo se nessuna fonte e' ok e almeno una e' auth o
        blocked (rete assente o chiavi tutte rifiutate), oppure con
        ``strict=True`` se una qualsiasi fonte utilizzabile e' auth o
        blocked.  Degraded/rate_limit/not_configured/excluded non fanno
        fallire il doctor: sono avvisi, la scansione puo' partire.
        """
        if strict:
            return 1 if self.has_failures else 0
        any_ok = any(item.state == STATE_OK for item in self.results)
        return 0 if any_ok or not self.has_failures else 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "timeout_seconds": self.timeout_seconds,
            "workers": self.workers,
            "summary": self.summary(),
            "results": [item.to_dict() for item in self.results],
        }


# --- Cache TTL --------------------------------------------------------------

class HealthCache:
    """Cache TTL degli esiti (memoria; file JSON solo se richiesto).

    La chiave di cache e' ``source_id|access|chiave-configurata-si/no``:
    mai il valore della chiave, mai un suo hash.  Se la chiave cambia
    entro il TTL serve ``refresh=True`` (documentato per la CLI).
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path) if path else None
        self._now = now_fn
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[float, SourceHealth]] = {}
        if self.path is not None:
            self._load()

    @staticmethod
    def _key(spec: ProbeSpec, key_configured: bool | None) -> str:
        flag = "na" if key_configured is None else ("si" if key_configured else "no")
        return f"{spec.source_id}|{spec.access}|{flag}"

    def get(
        self, spec: ProbeSpec, key_configured: bool | None,
        *, now: float | None = None,
    ) -> SourceHealth | None:
        with self._lock:
            entry = self._entries.get(self._key(spec, key_configured))
            if entry is None:
                return None
            expires_at, health = entry
            if expires_at <= (self._now() if now is None else now):
                self._entries.pop(self._key(spec, key_configured), None)
                return None
            return replace(health, cached=True)

    def put(
        self, spec: ProbeSpec, health: SourceHealth, ttl_seconds: int,
        *, now: float | None = None,
    ) -> None:
        if ttl_seconds <= 0 or health.state in (
            STATE_NOT_CONFIGURED, STATE_EXCLUDED,
        ):
            return
        with self._lock:
            self._entries[self._key(spec, health.key_configured)] = (
                (self._now() if now is None else now) + ttl_seconds,
                replace(health, cached=False),
            )
            while len(self._entries) > 256:
                oldest = min(self._entries, key=lambda k: self._entries[k][0])
                self._entries.pop(oldest, None)
            self._save_locked()

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._save_locked()

    def _load(self) -> None:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, Mapping):
            return
        now = self._now()
        for key, value in raw.items():
            if not isinstance(value, Mapping):
                continue
            try:
                expires_at = float(value.get("expires_at") or 0)
                health = SourceHealth.from_dict(value.get("health") or {})
            except (TypeError, ValueError):
                continue
            if (
                math.isfinite(expires_at)
                and expires_at > now
                and health.state in ALL_STATES
                and len(self._entries) < 256
            ):
                self._entries[str(key)] = (expires_at, health)

    def _save_locked(self) -> None:
        if self.path is None:
            return
        payload = {
            key: {"expires_at": expires_at, "health": health.to_dict()}
            for key, (expires_at, health) in self._entries.items()
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Temp unico: due processi doctor non si sovrascrivono lo
            # stesso .tmp a meta' scrittura.
            fd, tmp_name = tempfile.mkstemp(
                prefix=self.path.name + ".", suffix=".tmp",
                dir=str(self.path.parent),
            )
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(
                        json.dumps(payload, ensure_ascii=False, indent=1)
                    )
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, self.path)
            finally:
                try:
                    tmp.unlink()
                except OSError:
                    pass
        except OSError:
            # La cache e' un'ottimizzazione: un errore di scrittura non
            # deve far fallire il doctor.
            pass


_DEFAULT_CACHE = HealthCache()


def clear_default_cache() -> None:
    """Svuota la cache in memoria di processo (test/CLI --refresh)."""
    _DEFAULT_CACHE.clear()


def _ttl_for(spec: ProbeSpec, health: SourceHealth) -> int:
    if health.state == STATE_OK:
        return max(0, spec.cache_ttl_seconds)
    if health.state == STATE_RATE_LIMIT:
        retry = health.retry_after_seconds or 300
        return max(60, min(int(retry), 3600))
    if health.state == STATE_AUTH:
        return 300
    if health.state in (STATE_BLOCKED, STATE_DEGRADED):
        return 120
    return 0


# --- Classificazione --------------------------------------------------------

_RATE_MARKERS = (
    "rate limit", "rate_limit", "too many requests", "quota",
    "api count exceeded", "limit exceeded", "exceeded your",
    "max rate", "throttl",
)
_AUTH_MARKERS = (
    "invalid api key", "invalid apikey", "api key not valid",
    "invalid key", "unauthorized", "authentication failed",
    "invalid token", "token not valid", "invalid access token",
    "api key is required", "missing api key", "no api key",
    "invalid api token", "key is invalid", "invalid credentials",
)
_CREDITS_MARKERS = (
    "insufficient credits", "insufficient_quota", "insufficient quota",
    "out of credits", "credits exhausted", "payment required",
    "billing", "paid plan", "upgrade your plan", "plan required",
)
_CHALLENGE_MARKERS = (
    "complete the captcha", "please complete the captcha",
    "solve the captcha", "are you a robot", "verify you are human",
    "verify that you are human", "checking your browser",
    "just a moment", "attention required", "bot detection",
    "cf-challenge", "challenge-platform", "cdn-cgi/challenge",
    "g-recaptcha", "h-captcha", "cf-turnstile",
    "enable javascript and cookies to continue",
)
_TIMEOUT_MARKERS = ("timed out", "timeout", "deadline exceeded")
_BLOCKED_MARKERS = (
    "destinazione non consentita", "non consentit", "cgnat",
    "dns non riuscito", "name or service not known", "getaddrinfo",
    "gaierror", "name resolution", "nessun indirizzo pubblico",
    "connection refused", "connessione rifiutata", "errno 111",
    "connection reset", "reset by peer", "connection aborted",
    "broken pipe", "ssl", "certificate", "proxy", "errno 113",
    "host irraggiungibile", "network is unreachable", "unreachable",
    "security:", "blocked",
)


def _body_text(body: bytes | str | None) -> str:
    if body is None:
        return ""
    if isinstance(body, str):
        return body[:65536]
    return bytes(body[:65536]).decode("utf-8", "replace")



def _content_type(headers: Mapping[str, str] | None) -> str:
    for name, value in (headers or {}).items():
        if str(name).lower() == "content-type":
            return str(value).split(";", 1)[0].strip().lower()[:80]
    return ""


def _redacted_snippet(body: bytes | str | None, limit: int = 180) -> str:
    """Snippet diagnostico breve: niente tag, query URL o token lunghi."""
    text = _body_text(body)
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"https?://[^\s\"'<>]+", "[url]", text)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "[email]", text)
    text = re.sub(
        r"(?i)\b(api[_-]?key|apikey|token|secret|password|authorization)"
        r"\b\s*[:=]\s*[^\s,;\"']+",
        r"\1=[redatto]", text)
    text = re.sub(r"\b[A-Za-z0-9_\-]{20,}\b", "[redatto]", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _parse_json(raw: str) -> tuple[bool, Any]:
    stripped = raw.strip()
    if not stripped or stripped[0] not in "{[":
        return False, None
    try:
        return True, json.loads(stripped)
    except ValueError:
        return False, None


def _explicit_error_text(value: Any, depth: int = 0) -> str:
    """Solo campi errore espliciti, mai stringhe annidate nei dati."""
    if depth > 3:
        return ""
    parts: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            if name in {"error", "errors", "message", "detail", "details",
                        "title", "reason", "error_message", "error_description"}:
                if isinstance(item, (str, int, float)):
                    parts.append(str(item))
                else:
                    parts.append(_explicit_error_text(item, depth + 1))
            elif name == "status" and str(item) in {"0", "error", "failed"}:
                parts.append("status error")
    elif isinstance(value, list):
        for item in value[:5]:
            parts.append(_explicit_error_text(item, depth + 1))
    return " ".join(p for p in parts if p).lower()


def _is_challenge(text_lower: str) -> bool:
    return any(marker in text_lower for marker in _CHALLENGE_MARKERS)

def _retry_after(headers: Mapping[str, str] | None) -> int | None:
    from .sources.provider_health import parse_retry_after

    seconds = parse_retry_after(headers)
    return None if seconds is None else int(seconds + 0.999)


def _health(
    spec: ProbeSpec,
    state: str,
    detail: str,
    remedy: str = "",
    *,
    key_configured: bool | None = None,
    http_status: int | None = None,
    latency_ms: int | None = None,
    checked_at: float | None = None,
    retry_after_seconds: int | None = None,
    content_type: str = "",
    body_snippet: str = "",
) -> SourceHealth:
    return SourceHealth(
        source_id=spec.source_id,
        label=spec.label,
        access=spec.access,
        state=state,
        detail_it=detail,
        remedy_it=remedy,
        key_env=spec.key_env,
        key_configured=key_configured,
        http_status=http_status,
        latency_ms=latency_ms,
        checked_at=checked_at,
        retry_after_seconds=retry_after_seconds,
        quota_note=spec.quota_note,
        content_type=content_type,
        body_snippet=body_snippet,
    )


def classify_response(
    spec: ProbeSpec,
    *,
    status: int,
    headers: Mapping[str, str] | None = None,
    body: bytes | str | None = None,
    error: str = "",
    key_configured: bool | None = None,
    latency_ms: int | None = None,
    slow_threshold_ms: int | None = None,
    checked_at: float | None = None,
) -> SourceHealth:
    """Classifica una risposta (o un errore di rete) in italiano chiaro.

    Funzione pura. HTTP 200 con JSON valido e nessun campo errore
    esplicito e' ok: parole nei dati (cloudflare, captcha) non sono
    un challenge. Anti-bot solo marker HTML reali. Nel risultato
    finiscono solo content-type e snippet breve redatto.
    """
    label = spec.label
    key_name = spec.key_env or "la chiave"
    retry_after = _retry_after(headers)
    raw = _body_text(body)
    text = raw.lower()
    err = (error or "").lower()
    content_type = _content_type(headers)
    json_ok, json_value = _parse_json(raw)
    explicit_error = _explicit_error_text(json_value) if json_ok else ""
    # Nei JSON validi decidono solo i campi errore espliciti; nel testo
    # libero/HTML i marker dell'intero corpo.
    marker_text = explicit_error if json_ok else text
    common = dict(
        key_configured=key_configured, http_status=status or None,
        latency_ms=latency_ms, checked_at=checked_at,
        retry_after_seconds=retry_after,
        content_type=content_type,
        body_snippet=_redacted_snippet(body) if status else "",
    )

    def make(state: str, detail: str, remedy: str = "") -> SourceHealth:
        return _health(spec, state, detail, remedy, **common)

    # Nessuna risposta HTTP: errore di trasporto.
    if not status:
        if any(marker in err for marker in _TIMEOUT_MARKERS):
            return make(
                STATE_DEGRADED,
                f"{label} non ha risposto entro il tempo previsto "
                "(timeout): servizio lento o rete lenta, la fonte non "
                "e' necessariamente guasta.",
                "Riprova piu' tardi; se succede solo da questa rete, "
                "prova dal dispositivo con la connessione abituale.",
            )
        if any(marker in err for marker in _BLOCKED_MARKERS):
            return make(
                STATE_BLOCKED,
                f"Richiesta a {label} bloccata prima di arrivare al "
                "servizio (DNS/proxy/regole di sicurezza/connessione "
                "rifiutata): da questa rete la fonte non e' raggiungibile "
                "e il controllo non prova nulla sulla chiave.",
                "Verifica connessione e proxy; se il DNS restituisce "
                "indirizzi CGNAT del proxy, riprova dal dispositivo o "
                "con OSINTR_HTTP_PROXY configurato per gli host provider.",
            )
        return make(
            STATE_BLOCKED,
            f"{label} non raggiungibile (nessuna risposta HTTP): rete "
            "assente o servizio irraggiungibile da qui.",
            "Controlla la connessione e riprova piu' tardi.",
        )

    has_rate = status == 429 or any(m in marker_text for m in _RATE_MARKERS)
    has_auth = any(m in marker_text for m in _AUTH_MARKERS)
    has_credits = any(m in marker_text for m in _CREDITS_MARKERS)
    # Un JSON valido non e' una pagina challenge, qualunque parola
    # contengano i dati restituiti.
    has_challenge = (not json_ok) and _is_challenge(text)

    if status in spec.ok_statuses:
        return make(
            STATE_OK,
            f"{label} risponde (HTTP {status}: esito atteso per il "
            "target di esempio, il servizio e' attivo).",
        )

    if 200 <= status < 300:
        # Alcune API rispondono 200 con errore nel corpo (Etherscan,
        # HackerTarget, OpenCelliD): il corpo decide, non lo status.
        if has_rate and not has_auth:
            return make(
                STATE_RATE_LIMIT,
                f"{label} risponde ma segnala quota/frequenza superata "
                f"(HTTP {status} con avviso nel corpo): la chiave e' "
                "accettata, il limite gratuito e' esaurito per ora.",
                "Aspetta il reset della quota o riduci la frequenza "
                "delle scansioni su questa fonte.",
            )
        if has_auth or has_credits:
            return make(
                STATE_AUTH,
                f"{label} rifiuta l'accesso (HTTP {status} con errore "
                f"di chiave/piano nel corpo): controlla {key_name} e "
                "che il piano includa questa API.",
                f"Rigenera o ricopia {key_name} con: osintr --setup",
            )
        if has_challenge:
            return make(
                STATE_BLOCKED,
                f"{label} risponde con una pagina anti-bot/captcha "
                "invece dei dati: da questa rete (IP condiviso/proxy) "
                "la fonte e' bloccata.",
                "Riprova dal dispositivo con la connessione abituale; "
                "non e' un problema di chiave.",
            )
        if spec.expect_json and not json_ok:
            raw = raw.strip()
            if not raw:
                return make(
                    STATE_DEGRADED,
                    f"{label} risponde HTTP {status} con corpo vuoto: "
                    "risposta anomala, possibile portale/proxy che "
                    "intercetta la richiesta.",
                    "Riprova piu' tardi o da un'altra rete.",
                )
            try:
                json.loads(raw)
            except ValueError:
                return make(
                    STATE_DEGRADED,
                    f"{label} risponde HTTP {status} ma non in JSON "
                    "come atteso: endpoint cambiato o pagina "
                    "intermedia (proxy/portale).",
                    "Riprova piu' tardi; se persiste, l'endpoint va "
                    "riverificato nel codice della fonte.",
                )
        if (
            slow_threshold_ms is not None
            and latency_ms is not None
            and latency_ms > slow_threshold_ms
        ):
            return make(
                STATE_DEGRADED,
                f"{label} risponde (HTTP {status}) ma lentamente "
                f"({latency_ms} ms): utilizzabile, scansioni piu' lente.",
                "Nessuna azione necessaria; riprova se peggiora.",
            )
        extra = ""
        if spec.access == ACCESS_OPTIONAL_KEY and not key_configured:
            extra = (
                f" Funziona senza chiave; con {key_name} i limiti "
                "sarebbero piu' alti."
            )
        if spec.note and spec.access == ACCESS_ACCOUNT:
            extra = f" {spec.note}."
        kind = " con JSON valido" if json_ok else ""
        ctype = f" Content-Type: {content_type}." if content_type else ""
        return make(
            STATE_OK,
            f"{label} risponde correttamente (HTTP {status}{kind})"
            + (f" e accetta {key_name}." if key_configured else ".")
            + ctype + extra,
        )

    if status == 429 or (has_rate and status in (400, 403, 503)):
        wait = (
            f" Riprova tra circa {retry_after} secondi."
            if retry_after else " Riprova dopo il reset della quota."
        )
        return make(
            STATE_RATE_LIMIT,
            f"{label}: limite di frequenza/quota superato (HTTP {status}). "
            "La chiave non risulta rifiutata: e' il piano gratuito saturo."
            + wait,
            "Aspetta il reset o riduci la frequenza; il doctor usa la "
            "cache TTL per non consumare altre richieste.",
        )
    if status == 402 or has_credits:
        return make(
            STATE_AUTH,
            f"{label}: accesso negato per piano/crediti (HTTP {status}): "
            "crediti esauriti o funzione fuori dal piano attuale. "
            "Non e' una chiave mancante.",
            "Controlla crediti e piano sul sito del provider, oppure "
            "lascia la fonte fuori: la scansione continua senza.",
        )
    if status in (401, 403):
        if has_challenge and not key_configured:
            return make(
                STATE_BLOCKED,
                f"{label} blocca la richiesta con anti-bot/captcha "
                f"(HTTP {status}) da questa rete.",
                "Riprova dal dispositivo con la connessione abituale.",
            )
        if spec.access == ACCESS_FREE or (
            spec.access == ACCESS_OPTIONAL_KEY and not key_configured
        ):
            if spec.access == ACCESS_OPTIONAL_KEY:
                return make(
                    STATE_NOT_CONFIGURED,
                    f"{label} richiede ora una chiave per questa "
                    f"richiesta (HTTP {status}) e {key_name} non e' "
                    "impostata: fonte saltata, non e' un errore.",
                    f"Se ti serve, crea la chiave gratuita e inseriscila "
                    "con: osintr --setup",
                )
            return make(
                STATE_BLOCKED,
                f"{label} rifiuta la richiesta senza chiave "
                f"(HTTP {status}): probabile blocco anti-bot o IP "
                "condiviso, non un guasto di osintr.",
                "Riprova piu' tardi o dal dispositivo.",
            )
        return make(
            STATE_AUTH,
            f"{label} rifiuta {key_name} (HTTP {status}): chiave non "
            "valida, revocata, copiata male o API non sottoscritta "
            "per questo account.",
            f"Controlla/rigenera la chiave sul sito del provider e "
            "reinseriscila con: osintr --setup",
        )
    if status in (408, 504):
        return make(
            STATE_DEGRADED,
            f"{label} va in timeout lato server (HTTP {status}): "
            "servizio sovraccarico o lento in questo momento.",
            "Riprova piu' tardi.",
        )
    if status == 404:
        return make(
            STATE_DEGRADED,
            f"{label}: endpoint di controllo non trovato (HTTP 404): "
            "l'API puo' essere cambiata o il target di esempio non "
            "esiste piu'.",
            "Riverifica l'endpoint della fonte; la scansione potrebbe "
            "comunque funzionare sui target reali.",
        )
    if 300 <= status < 400:
        return make(
            STATE_DEGRADED,
            f"{label} risponde con un redirect non seguito "
            f"(HTTP {status}): endpoint spostato o portale intermedio.",
            "Riprova piu' tardi; se persiste, l'endpoint va aggiornato.",
        )
    if status >= 500:
        return make(
            STATE_DEGRADED,
            f"{label} ha un problema lato server (HTTP {status}): "
            "guasto temporaneo del provider, chiave non in causa.",
            "Riprova piu' tardi.",
        )
    return make(
        STATE_DEGRADED,
        f"{label} risponde HTTP {status} alla probe di esempio: "
        "richiesta rifiutata o endpoint cambiato, esito non conclusivo "
        "sulla chiave.",
        "Riprova piu' tardi; se persiste, riverifica l'endpoint.",
    )


# --- Esecuzione probe ---------------------------------------------------------

def _resolve_http_and_keys(
    runtime: Any,
    http: HttpClient | None,
    key_provider: Any,
) -> tuple[HttpClient, Callable[[str], str | None]]:
    client = http if http is not None else getattr(runtime, "http", None)
    if client is None and runtime is not None and hasattr(runtime, "get"):
        client = runtime  # e' stato passato direttamente un HttpClient
    if client is None:
        raise ValueError(
            "doctor live: serve un Runtime (con .http e .api_key) oppure "
            "un client HTTP esplicito"
        )
    if key_provider is not None:
        if isinstance(key_provider, Mapping):
            return client, lambda name: key_provider.get(name) or None
        return client, key_provider
    api_key = getattr(runtime, "api_key", None)
    if callable(api_key):
        return client, api_key
    return client, lambda name: os.environ.get(name) or None


def _probe_http(client: HttpClient, timeout: float) -> HttpClient:
    """Client dedicato alla probe: timeout breve, niente retry, no cache scan.

    Se il runtime usa ``CachedHttpClient`` si scende al client interno:
    una risposta in cache di scansione maschererebbe lo stato live (la
    cache TTL del doctor e' separata).  Se e' ``HttpClientAdapter`` lo
    si clona con timeout breve conservando il proxy opt-in; i fake dei
    test passano invariati.
    """
    inner = getattr(client, "inner", None)
    if inner is not None and hasattr(inner, "get"):
        client = inner
    try:
        from .sources.http_client import HttpClientAdapter
    except Exception:  # pragma: no cover - import difensivo
        return client
    if isinstance(client, HttpClientAdapter):
        return HttpClientAdapter(
            timeout=timeout,
            max_bytes=min(client.max_bytes, 512_000),
            delay=min(client.delay, 0.2),
            retries=0,
            max_redirects=client.max_redirects,
            retry_delay=0.0,
            proxy=client.proxy_url,
            environ={},
        )
    return client


def _request_parts(
    spec: ProbeSpec, key: str | None
) -> tuple[str, dict[str, str], bytes | None]:
    params = dict(spec.params)
    headers: dict[str, str] = {
        "User-Agent": "osintr doctor-live (controllo fonti)",
        "Accept": "application/json, text/plain, */*",
    }
    headers.update(dict(spec.headers))
    if key:
        if spec.auth_query:
            params[spec.auth_query] = key
        if spec.auth_header:
            headers[spec.auth_header] = f"{spec.auth_prefix}{key}"
            for extra in spec.auth_extra_headers:
                headers[extra] = key
        if spec.auth_basic:
            token = base64.b64encode(f"{key}:".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
    url = spec.url
    if params:
        query = urllib.parse.urlencode(params, doseq=True)
        url = f"{url}{'&' if '?' in url else '?'}{query}"
    body: bytes | None = None
    if spec.method == "POST":
        payload = dict(spec.payload)
        if spec.payload_form:
            body = urllib.parse.urlencode(payload, doseq=True).encode()
            headers.setdefault(
                "Content-Type", "application/x-www-form-urlencoded"
            )
        else:
            body = json.dumps(payload).encode()
            headers.setdefault("Content-Type", "application/json")
    return url, headers, body


def _probe_one(
    spec: ProbeSpec,
    client: HttpClient,
    key: str | None,
    *,
    timeout: float,
    now_fn: Callable[[], float],
    monotonic_fn: Callable[[], float],
    host_locks: dict[str, threading.Lock],
    host_locks_guard: threading.Lock,
) -> SourceHealth:
    key_configured = bool(key) if spec.key_env else None
    spec_timeout = spec.timeout_seconds or timeout
    spec_timeout = max(0.5, min(float(spec_timeout), MAX_TIMEOUT_SECONDS))
    probe_client = _probe_http(client, spec_timeout)
    url, headers, body = _request_parts(spec, key)
    with host_locks_guard:
        lock = host_locks.setdefault(spec.host, threading.Lock())
    started = monotonic_fn()
    try:
        with lock:
            if spec.method == "POST":
                response = probe_client.post(url, data=body, headers=headers)
            else:
                response = probe_client.get(url, headers=headers)
    except Exception as exc:  # il port non dovrebbe sollevare, i fake si'
        latency = int((monotonic_fn() - started) * 1000)
        # Solo il nome della classe: il testo potrebbe contenere la chiave
        # (es. header non valido) e non deve uscire.
        return classify_response(
            spec, status=0, error=f"{type(exc).__name__}: errore di rete",
            key_configured=key_configured, latency_ms=latency,
            checked_at=now_fn(),
        )
    latency = int((monotonic_fn() - started) * 1000)
    return classify_response(
        spec,
        status=int(getattr(response, "status", 0) or 0),
        headers=getattr(response, "headers", {}) or {},
        body=getattr(response, "body", b"") or b"",
        error=str(getattr(response, "error", "") or ""),
        key_configured=key_configured,
        latency_ms=latency,
        slow_threshold_ms=int(spec_timeout * 750),
        checked_at=now_fn(),
    )


def _static_result(
    spec: ProbeSpec, key_configured: bool | None, now: float
) -> SourceHealth | None:
    """Esito senza rete per escluse/non configurate, o None se da sondare."""
    if spec.access == ACCESS_DISABLED or spec.key_env in DISABLED_BY_CHOICE:
        return _health(
            spec, STATE_EXCLUDED,
            f"{spec.label}: {spec.excluded_reason}.",
            key_configured=False, checked_at=now,
        )
    if spec.access == ACCESS_PAID:
        return _health(
            spec, STATE_EXCLUDED,
            f"{spec.label}: {spec.excluded_reason}.",
            key_configured=key_configured, checked_at=now,
        )
    if not spec.probeable:
        return _health(
            spec, STATE_EXCLUDED,
            f"{spec.label}: nessuna probe harmless disponibile; "
            f"{spec.excluded_reason or spec.note or 'fonte non provata'}.",
            key_configured=key_configured, checked_at=now,
        )
    if spec.requires_key and not key_configured:
        return _health(
            spec, STATE_NOT_CONFIGURED,
            f"{spec.label}: {spec.key_env} non impostata, fonte saltata "
            "senza nessuna chiamata. E' una chiave gratuita facoltativa: "
            "la scansione continua senza questi dati.",
            "Se ti serve, crea la chiave gratuita e inseriscila con: "
            "osintr --setup",
            key_configured=False, checked_at=now,
        )
    return None


def run_live_doctor(
    runtime: Any = None,
    *,
    http: HttpClient | None = None,
    key_provider: Any = None,
    source_ids: Sequence[str] | None = None,
    include_free: bool = True,
    include_keyed: bool = True,
    include_paid: bool = False,
    include_excluded: bool = True,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    workers: int = DEFAULT_WORKERS,
    use_cache: bool = True,
    refresh: bool = False,
    cache: HealthCache | None = None,
    cache_path: str | Path | None = None,
    now_fn: Callable[[], float] = time.time,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> DoctorLiveReport:
    """Esegue il doctor live (opt-in: questa chiamata fa rete vera).

    ``runtime`` e' il ``Runtime`` di ``osintr.app`` (usa ``runtime.http``
    e ``runtime.api_key``); in alternativa ``http=`` + ``key_provider=``
    (callable ``nome -> valore|None`` o mapping) per test/CLI speciali.
    I valori delle chiavi servono solo a costruire la richiesta e non
    finiscono in risultati, stampa o cache.

    ``include_paid=True`` sonda anche i provider a pagamento *se* hanno
    una chiave; senza chiave restano ``excluded`` (mai "mancanti").
    ``refresh=True`` ignora la cache in lettura e la riscrive.
    """
    client, get_key = _resolve_http_and_keys(runtime, http, key_provider)
    timeout = max(0.5, min(float(timeout_seconds), MAX_TIMEOUT_SECONDS))
    worker_count = max(1, min(int(workers), MAX_WORKERS))

    catalog = list(SOURCE_CATALOG)
    if source_ids is not None:
        wanted = [str(item).strip().lower() for item in source_ids if str(item).strip()]
        known = catalog_by_id()
        unknown = [item for item in wanted if item not in known]
        if unknown:
            raise ValueError(
                "fonti sconosciute per il doctor live: "
                + ", ".join(sorted(set(unknown)))
                + ". Fonti note: " + ", ".join(sorted(known))
            )
        catalog = [known[item] for item in dict.fromkeys(wanted)]
    else:
        selected: list[ProbeSpec] = []
        for spec in catalog:
            if spec.access == ACCESS_FREE and not include_free:
                continue
            if spec.access in (ACCESS_FREE_KEY, ACCESS_OPTIONAL_KEY) \
                    and not include_keyed:
                continue
            if spec.access in (ACCESS_PAID, ACCESS_DISABLED) \
                    and not include_excluded and not include_paid:
                continue
            selected.append(spec)
        catalog = selected

    active_cache = cache
    if active_cache is None and cache_path is not None:
        active_cache = HealthCache(cache_path, now_fn=now_fn)
    if active_cache is None:
        active_cache = _DEFAULT_CACHE

    now = now_fn()
    results: dict[str, SourceHealth] = {}
    to_probe: list[tuple[ProbeSpec, str | None]] = []
    for spec in catalog:
        key: str | None = None
        if spec.key_env and spec.key_env not in DISABLED_BY_CHOICE:
            raw_key = get_key(spec.key_env)
            key = "".join(str(raw_key).split()) if raw_key else None
        key_configured = bool(key) if spec.key_env else None
        static = _static_result(spec, key_configured, now)
        if static is not None:
            # Unico caso in cui una "esclusa" viene sondata: provider a
            # pagamento, richiesta esplicita e chiave presente.
            if not (
                include_paid
                and spec.access == ACCESS_PAID
                and key
                and spec.probeable
            ):
                results[spec.source_id] = static
                continue
        if use_cache and not refresh:
            cached = active_cache.get(spec, key_configured, now=now_fn())
            if cached is not None:
                results[spec.source_id] = cached
                continue
        to_probe.append((spec, key))

    if to_probe:
        host_locks: dict[str, threading.Lock] = {}
        host_guard = threading.Lock()

        def job(item: tuple[ProbeSpec, str | None]) -> SourceHealth:
            spec, key = item
            return _probe_one(
                spec, client, key, timeout=timeout, now_fn=now_fn,
                monotonic_fn=monotonic_fn, host_locks=host_locks,
                host_locks_guard=host_guard,
            )

        key_by_id = {spec.source_id: key for spec, key in to_probe}
        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=worker_count, thread_name_prefix="osintr-doctor-live"
        )
        try:
            futures = {executor.submit(job, item): item[0] for item in to_probe}
            # Deadline complessiva prudente: le probe reali hanno timeout
            # socket; un client iniettato che si blocca non deve bloccare
            # il doctor per sempre.
            deadline = timeout * 2 + 5.0
            done, pending = concurrent.futures.wait(futures, timeout=deadline)
            for future in done:
                spec = futures[future]
                try:
                    health = future.result()
                except Exception as exc:  # difensivo: mai perdere una fonte
                    health = classify_response(
                        spec, status=0,
                        error=f"{type(exc).__name__}: errore di rete",
                        key_configured=bool(key_by_id.get(spec.source_id))
                        if spec.key_env else None,
                        checked_at=now_fn(),
                    )
                results[spec.source_id] = health
                if use_cache:
                    active_cache.put(spec, health, _ttl_for(spec, health), now=now_fn())
            for future in pending:
                spec = futures[future]
                health = _health(
                    spec, STATE_DEGRADED,
                    f"{spec.label} non ha risposto entro la deadline del "
                    "doctor live: probe interrotta per non bloccare il "
                    "controllo, esito non conclusivo sulla chiave.",
                    "Riprova piu' tardi o controlla la fonte da sola.",
                    key_configured=bool(key_by_id.get(spec.source_id))
                    if spec.key_env else None,
                    checked_at=now_fn(),
                )
                results[spec.source_id] = health
                if use_cache:
                    active_cache.put(spec, health, _ttl_for(spec, health), now=now_fn())
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    ordered = tuple(results[spec.source_id] for spec in catalog)
    return DoctorLiveReport(
        results=ordered, generated_at=now,
        timeout_seconds=timeout, workers=worker_count,
    )


# Alias con i nomi che la CLI potrebbe preferire.
run_doctor_live = run_live_doctor
probe_source_health = run_live_doctor


def print_live_doctor_report(
    report: DoctorLiveReport,
    out: TextIO | None = None,
    *,
    strict: bool = False,
) -> int:
    """Stampa il rapporto in italiano; restituisce l'exit code (0/1)."""
    import sys

    stream = out if out is not None else sys.stdout
    marks = {
        STATE_OK: "[OK]",
        STATE_DEGRADED: "[!]",
        STATE_RATE_LIMIT: "[!]",
        STATE_NOT_CONFIGURED: "[-]",
        STATE_EXCLUDED: "[=]",
        STATE_AUTH: "[X]",
        STATE_BLOCKED: "[X]",
    }

    def say(text: str = "") -> None:
        print(text, file=stream)

    say("=" * 60)
    say("CONTROLLO LIVE DELLE FONTI OSINTR (opt-in)")
    say("=" * 60)
    say(
        "Una probe di sola lettura per fonte su target di esempio; "
        "nessuna generazione AI, nessuna scansione avviata. "
        f"Timeout {report.timeout_seconds:g} s, "
        f"concorrenza {report.workers}."
    )
    order = (
        STATE_AUTH, STATE_BLOCKED, STATE_RATE_LIMIT, STATE_DEGRADED,
        STATE_NOT_CONFIGURED, STATE_EXCLUDED, STATE_OK,
    )
    for state in order:
        group = [item for item in report.results if item.state == state]
        if not group:
            continue
        say(f"\n{_STATE_LABELS_IT[state]} ({len(group)})")
        for item in group:
            bits = [f"{marks[state]} {item.label}"]
            bits.append(f"[{_ACCESS_LABELS_IT.get(item.access, item.access)}]")
            if item.key_env:
                bits.append(
                    f"{item.key_env}: "
                    + ("impostata" if item.key_configured else "non impostata")
                )
            if item.http_status:
                bits.append(f"HTTP {item.http_status}")
            if item.latency_ms is not None and not item.cached:
                bits.append(f"{item.latency_ms} ms")
            if item.cached:
                bits.append("da cache TTL")
            say("  " + " - ".join(bits))
            say(f"      {item.detail_it}")
            if state != STATE_OK and (item.content_type or item.body_snippet):
                diag = item.content_type or "content-type assente"
                if item.body_snippet:
                    diag += f" | snippet redatto: {item.body_snippet}"
                say(f"      Diagnosi: {diag}")
            if item.remedy_it:
                say(f"      Rimedio: {item.remedy_it}")
            if item.quota_note and state == STATE_OK:
                say(f"      Quota probe: {item.quota_note}.")
    counts = report.summary()
    say("")
    say("-" * 60)
    say(
        "Riepilogo: "
        f"{counts[STATE_OK]} ok, {counts[STATE_DEGRADED]} degradate, "
        f"{counts[STATE_BLOCKED]} bloccate, {counts[STATE_AUTH]} "
        f"chiave/accesso, {counts[STATE_RATE_LIMIT]} rate-limit, "
        f"{counts[STATE_NOT_CONFIGURED]} non configurate, "
        f"{counts[STATE_EXCLUDED]} escluse per scelta/a pagamento "
        f"(non mancanti); {counts['cached']} da cache."
    )
    code = report.exit_code(strict=strict)
    if code:
        say(
            "Nessuna fonte utilizzabile risponde: controlla rete/proxy "
            "e chiavi prima della scansione."
        )
    elif report.has_failures:
        say(
            "Puoi procedere: alcune fonti sono bloccate o con chiave "
            "rifiutata e verranno saltate, le altre rispondono."
        )
    else:
        say("Fonti a posto per partire (avvisi sopra a parte).")
    return code
