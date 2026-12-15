"""Security-first HTTP adapter for the new runtime.

The adapter never follows redirects through a generic URL opener.  Each hop is
parsed, resolved and connected to the exact validated address before its
response is considered.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Mapping, cast


from ..providers.errors import translate_provider_error


class HttpSecurityError(ValueError):
    """The URL or its resolved destination violates the HTTP policy."""


class UnverifiableDnsError(HttpSecurityError):
    """Il DNS di sistema ha restituito solo indirizzi non verificabili.

    Succede sulle reti con proxy di egresso il cui resolver risolve ogni
    host in indirizzi CGNAT (198.18.0.0/15): quegli indirizzi appartengono
    al proxy, non al servizio richiesto, quindi non sono mai l'indirizzo
    reale del servizio e non vanno analizzati come se lo fossero. Il
    client HTTP, quando puo', ritenta la risoluzione via DNS-over-HTTPS
    (``osintr.sources.doh``); se anche DoH non e' disponibile, la
    richiesta fallisce con questo errore invece di usare un IP falso.
    """

    def __init__(
        self,
        host: str,
        addresses: list[str] | None = None,
        *,
        cgnat: bool = False,
    ) -> None:
        self.host = host
        self.addresses = list(addresses or [])
        self.cgnat = cgnat
        if cgnat:
            detail = (
                f"DNS di {host} ha restituito solo indirizzi CGNAT non "
                f"verificabili ({', '.join(self.addresses) or 'nessun indirizzo'}): "
                "destinazione non consentita, il DNS di sistema su questa "
                "rete non restituisce gli indirizzi reali (gli indirizzi "
                "198.18.0.0/15 appartengono al proxy di egresso, non al "
                "servizio richiesto). L'indirizzo non e' verificabile: usa "
                "la risoluzione DNS-over-HTTPS per ottenere l'indirizzo reale."
            )
        elif self.addresses:
            detail = (
                f"indirizzo DNS non valido per {host}: "
                f"{', '.join(self.addresses)} (destinazione non consentita, "
                "l'indirizzo non e' verificabile: non e' un indirizzo "
                "pubblico reale)"
            )
        else:
            detail = (
                f"DNS di {host} non ha restituito alcun indirizzo pubblico: "
                "destinazione non consentita, l'indirizzo non e' "
                "verificabile."
            )
        super().__init__(detail)



class ConnectionAttemptsError(OSError):
    """Tutti gli indirizzi risolti hanno fallito, con dettaglio per famiglia."""

    def __init__(
        self, host: str, attempts: list[str], technical_attempts: list[str] | None = None
    ) -> None:
        self.host = host
        self.attempts = list(attempts)
        self.technical_attempts = list(technical_attempts or [])
        detail = "; ".join(attempts) or "nessun indirizzo provato"
        super().__init__(
            f"{host} non è raggiungibile: connessione non riuscita su tutti gli indirizzi "
            f"provati (IPv4 provati prima di IPv6): {detail}. "
            "Se compare Errno 113 su IPv6, la rete del dispositivo non "
            "instrada IPv6: serve un indirizzo IPv4 raggiungibile o "
            "ripetere quando il servizio torna raggiungibile."
        )


def _order_addresses(addresses: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """IPv4 prima di IPv6, deduplicati, conservando fallback di entrambe."""
    unique: list[tuple[int, str]] = []
    for item in addresses:
        if item not in unique:
            unique.append(item)
    ipv4 = [item for item in unique if ":" not in item[1]]
    ipv6 = [item for item in unique if ":" in item[1]]
    # Non tagliare via l'unico IPv4 se DNS/DoH restituiscono molti IPv6.
    return ipv4[:4] + ipv6[:2]

# --- Indirizzi CGNAT / non verificabili -----------------------------------
#
# 198.18.0.0/15 (RFC 2544, benchmarking/CGNAT): su questa macchina il
# resolver di sistema risolve OGNI host in 198.18.x.x. Quegli IP sono del
# proxy di egresso, non del servizio: trattarli come indirizzi reali ha
# gia' prodotto un'analisi AI falsa (25 domini "su IP sequenziali" =
# presunta infrastruttura coordinata, in realta' IP del proxy). Quindi:
# un IP CGNAT (e in generale un IP non globale) non e' mai un indirizzo
# reale verificabile: va scartato e segnalato in italiano, mai analizzato.
CGNAT_NETWORK = ipaddress.ip_network("198.18.0.0/15")


def is_cgnat_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True se l'indirizzo e' nel blocco CGNAT 198.18.0.0/15."""
    try:
        ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(value)
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NETWORK


def is_verifiable_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True solo per un indirizzo pubblico reale (globale, non CGNAT).

    Un IP CGNAT o comunque non globale non e' verificabile: non va mai
    usato come indirizzo reale del servizio ne' analizzato come tale.
    """
    try:
        ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(ip.is_global) and not is_cgnat_ip(ip)


def classify_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """``"pubblico"`` | ``"cgnat"`` | ``"non-pubblico"`` | ``"non-valido"``."""
    try:
        ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(value)
    except ValueError:
        return "non-valido"
    if is_cgnat_ip(ip):
        return "cgnat"
    if ip.is_global:
        return "pubblico"
    return "non-pubblico"


# --- Supporto proxy (opt-in, allowlist chiusa) ---------------------------
#
# RISCHIO (leggere prima di attivarlo): il proxy vede il traffico verso gli
# host in allowlist, comprese le chiavi API inviate negli header a quei
# provider, e potrebbe registrarlo o modificarlo. Per questo il proxy:
#   * e' SPENTO di default e si attiva solo con opt-in esplicito
#     (variabile d'ambiente OSINTR_HTTP_PROXY, oppure parametro ``proxy=``
#     del costruttore);
#   * viene usato SOLO per gli host della allowlist chiusa qui sotto
#     (API dei provider del tool, mai domini/IP forniti dall'utente come
#     target di scansione e mai altri host);
#   * NON disattiva la guardia anti-SSRF: per ogni host fuori allowlist
#     e per ogni target di scansione restano attivi DNS pubblico,
#     connessione diretta all'IP validato e blocco degli IP non pubblici.
# Quando il proxy e' attivo, la risoluzione DNS dell'host in allowlist la
# fa il proxy (non il client): e' necessario perche' su alcune reti il DNS
# locale risolve gli host in indirizzi CGNAT (198.18.x.x) che la guardia
# anti-SSRF rifiuterebbe. L'host resta comunque vincolato alla allowlist:
# il proxy non viene mai usato per un host che non vi compare.
#
# Il proxy accetta solo URL http:// (senza credenziali): un proxy https://
# non e' supportato e viene rifiutato in costruzione. La porta di default
# e' 8080.
PROXY_ENV_VAR = "OSINTR_HTTP_PROXY"

PROXY_ALLOWLIST: frozenset[str] = frozenset(
    {
        # AI / sintesi
        "generativelanguage.googleapis.com",
        "api.groq.com",
        "openrouter.ai",
        # Threat intelligence / reputazione
        "api.virustotal.com",
        "otx.alienvault.com",
        "urlscan.io",
        "api.greynoise.io",
        "urlhaus-api.abuse.ch",
        "threatfox-api.abuse.ch",
        "mb-api.abuse.ch",
        "api.securitytrails.com",
        # Geospaziale / meteo
        "archive-api.open-meteo.com",
        "api.open-meteo.com",
        "nominatim.openstreetmap.org",
        "overpass-api.de",
        "graph.mapillary.com",
        "catalogue.dataspace.copernicus.eu",
        "identity.dataspace.copernicus.eu",
        "eodata.dataspace.copernicus.eu",
        "zipper.dataspace.copernicus.eu",
        # Infrastruttura / porte / domini
        "search.censys.io",
        "app.netlas.io",
        "api.abuseipdb.com",
        "api.shodan.io",
        "internetdb.shodan.io",
        "api.hackertarget.com",
        "crt.sh",
        "ip-api.com",
        "services.nvd.nist.gov",
        # Blockchain / crypto
        "api.etherscan.io",
        "apilist.tronscanapi.com",
        "mempool.space",
        "litecoinspace.org",
        "api.blockcypher.com",
        "api.trongrid.io",
        "api.mainnet-beta.solana.com",
        "solana-rpc.publicnode.com",
        "bsc-dataseed.binance.org",
        "bsc-rpc.publicnode.com",
        "ethereum-rpc.publicnode.com",
        "polygon-bor-rpc.publicnode.com",
        "arbitrum-one-rpc.publicnode.com",
        "avalanche-c-chain-rpc.publicnode.com",
        "base-rpc.publicnode.com",
        "optimism-rpc.publicnode.com",
        # Ricerca / registri / sanzioni
        "free.intelx.io",
        "api.company-information.service.gov.uk",
        "api.opensanctions.org",
        "api.opencorporates.com",
        "api.gleif.org",
        "data.trade.gov",
        "www.treasury.gov",
        "sanctionslistservice.ofac.treas.gov",
        # Backend S3 del download OFAC: sanctionslistservice reindirizza
        # (302) a questo host con URL pre-firmato; senza di esso il
        # download OFAC morirebbe sul DNS di sistema (CGNAT, vedi sotto).
        "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com",
        "ec.europa.eu",
        "brasilapi.com.br",
        "minhareceita.org",
        "api.casadosdados.com.br",
        "rdap.org",
        # DNS-over-HTTPS: quando il DNS di sistema restituisce solo
        # indirizzi CGNAT non verificabili, la risoluzione viene rifatta
        # via DoH attraverso il proxy (osintr.sources.doh).
        "dns.google",
        "cloudflare-dns.com",
        # VirusTotal API v3: l'endpoint reale e' www.virustotal.com
        # (non api.virustotal.com); senza questo host la scansione VT
        # cadeva sulla guardia anti-SSRF per il DNS CGNAT.
        "www.virustotal.com",
        # Web pubblico / email
        "api.github.com",
        "github.com",
        "html.duckduckgo.com",
        "lite.duckduckgo.com",
        "www.bing.com",
        "t.me",
        "www.gravatar.com",
        "api.xposedornot.com",
        "archive.org",
        "web.archive.org",
        "index.commoncrawl.org",
        # Nuovi provider gratuiti (dicembre 2026): societa', routing,
        # breach, infostealer, email pubbliche, archivio Reddit.
        "offshoreleaks.icij.org",
        "stat.ripe.net",
        "leakcheck.io",
        "cavalier.hudsonrock.com",
        "api.hunter.io",
        "arctic-shift.photon-reddit.com",
        # Fonti INT da dati pubblici (dicembre 2026): voli, navi,
        # celle, vulnerabilita' sfruttate, EDGAR, statistiche.
        "opensky-network.org",
        "ais.openwaters.io",
        "opencellid.org",
        "www.cisa.gov",
        "api.first.org",
        "www.sec.gov",
        "data.sec.gov",
        "efts.sec.gov",
        "servicios.ine.es",
        # Prove concrete (dicembre 2026): registri regolatori ESMA/
        # CONSOB e registro societario portoghese (eInforma).
        "www.esma.europa.eu",
        "www.einforma.pt",
        # InSAR (dicembre 2026): EGMS Copernicus e ASF HyP3/Earthdata.
        "egms.land.copernicus.eu",
        "land.copernicus.eu",
        "hyp3-api.asf.alaska.edu",
        # Registri societari paesi v0.17.0 (fonti ufficiali gratuite).
        "recherche-entreprises.api.gouv.fr",
        "data.brreg.no",
        "avoindata.prh.fi",
        "ares.gov.cz",
        "api-krs.ms.gov.pl",
        "www.zefix.admin.ch",
        "urs.earthdata.nasa.gov",
    }
)


def is_proxy_allowed_host(host: str) -> bool:
    """True solo per un host esatto della allowlist proxy (niente wildcard,
    niente sottodomini: ``evil-api.groq.com`` e ``api.groq.com.evil.com``
    non sono consentiti)."""

    return host.lower().rstrip(".") in PROXY_ALLOWLIST


def _parse_proxy_url(value: str) -> tuple[str, int]:
    """Valida l'URL del proxy; restituisce (host, porta)."""
    text = value.strip()
    if not text:
        raise ValueError("URL proxy vuoto")
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise ValueError("URL proxy non valido") from exc
    if parsed.scheme.lower() != "http":
        raise ValueError(
            "il proxy deve essere un URL http:// (i proxy https:// non sono supportati)"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credenziali nell'URL proxy non consentite")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("host proxy mancante")
    try:
        port = parsed.port or 8080
    except ValueError as exc:
        raise ValueError("porta proxy non valida") from exc
    if port < 1 or port > 65535:
        raise ValueError("porta proxy non valida")
    return host, port


def _resolve_proxy_url(
    proxy: str | None, environ: Mapping[str, str] | None
) -> str | None:
    """Opt-in esplicito: parametro ``proxy=`` oppure variabile d'ambiente
    OSINTR_HTTP_PROXY. Senza nessuno dei due il proxy resta spento."""
    if proxy is not None:
        return proxy.strip() or None
    env = os.environ if environ is None else environ
    value = env.get(PROXY_ENV_VAR)
    return value.strip() if value and value.strip() else None


def _follow_redirect(
    current: str,
    status: int,
    location: str,
    method: str,
    data: bytes | None,
    hop: int,
    max_redirects: int,
) -> tuple[str, str, bytes | None]:
    """Valida un redirect e restituisce (nuovo URL, metodo, body)."""
    if hop >= max_redirects:
        raise HttpSecurityError("limite redirect superato")
    if not location.strip() or any(ord(char) < 32 for char in location):
        raise HttpSecurityError("Location vuoto o contiene caratteri di controllo")
    next_url = urllib.parse.urljoin(current, location)
    _url_parts(next_url)
    if status == 303 or (status in {301, 302} and method == "POST"):
        method, data = "GET", None
    return next_url, method, data


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    set_cookies: list[str] = field(default_factory=list)
    error: str = ""
    # Testo grezzo dell'eccezione (inglese, es. "TimeoutError: timed out"):
    # dettaglio tecnico, mai mostrato all'utente. Il campo ``error`` e'
    # invece gia' tradotto in italiano chiaro (vedi
    # ``osintr.providers.errors.translate_provider_error``); chi lo
    # mostra (``http_failure``) lo conserva qui come ``dettaglio_tecnico``.
    error_detail: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> object:
        return json.loads(self.text)


def _public_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(value)
    if is_cgnat_ip(ip):
        # Messaggio specifico: un IP CGNAT non e' l'indirizzo reale del
        # servizio ma quello del proxy/DNS locale, e non va mai analizzato
        # come se lo fosse (caso qzxbank: conclusioni AI false su IP del
        # proxy). La frase "destinazione non consentita" resta perche' la
        # traduzione centralizzata degli errori la riconosce.
        raise HttpSecurityError(
            f"destinazione IP non consentita: {ip} (indirizzo CGNAT "
            "198.18.0.0/15: non e' l'indirizzo reale del servizio ma "
            "quello del proxy di egresso; l'indirizzo non e' verificabile, "
            "usa la risoluzione DNS-over-HTTPS per ottenere l'indirizzo reale)"
        )
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise HttpSecurityError(f"destinazione IP non consentita: {ip}")
    return ip


def _url_parts(url: str) -> tuple[urllib.parse.SplitResult, str, int]:
    if not isinstance(url, str) or any(ord(char) < 32 for char in url):
        raise HttpSecurityError("URL non valido")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise HttpSecurityError("URL non valido") from exc
    decoded_path = urllib.parse.unquote(parsed.path or "")
    decoded_query = urllib.parse.unquote(parsed.query or "")
    if any(char in decoded_path + decoded_query for char in "\r\n"):
        raise HttpSecurityError("URL contiene caratteri di controllo codificati")
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise HttpSecurityError("schema URL non consentito")
    try:
        if parsed.username is not None or parsed.password is not None:
            raise HttpSecurityError("credenziali nell'URL non consentite")
        raw_host = parsed.hostname
        if not raw_host:
            raise HttpSecurityError("host URL mancante")
        try:
            ipaddress.ip_address(raw_host)
            host = raw_host.lower().rstrip(".")
        except ValueError:
            host = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
    except HttpSecurityError:
        raise
    except (UnicodeError, ValueError) as exc:
        raise HttpSecurityError("host o porta URL non validi") from exc
    if not host or port < 1 or port > 65535:
        raise HttpSecurityError("host o porta URL non validi")
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port is not None and port != (443 if scheme == "https" else 80):
        netloc += f":{port}"
    normalized = parsed._replace(scheme=scheme, netloc=netloc).geturl()
    return urllib.parse.urlsplit(normalized), host, port


def _resolve_public(host: str, port: int) -> list[tuple[int, str]]:
    """Risoluzione DNS di sistema con guardia anti-SSRF.

    Restituisce solo indirizzi pubblici reali: gli indirizzi non globali
    (CGNAT inclusi) vengono scartati, mai usati. Se il DNS restituisce
    SOLO indirizzi non verificabili, solleva :class:`UnverifiableDnsError`
    (mai un indirizzo falso): il chiamante puo' ritentare via DoH.
    """
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise HttpSecurityError(f"DNS non riuscito per {host}: {exc}") from exc
    found: list[tuple[int, str]] = []
    non_global: list[str] = []
    cgnat: list[str] = []
    for family, _, _, _, sockaddr in answers:
        address = cast(str, sockaddr[0])
        try:
            _public_ip(address)
        except HttpSecurityError:
            # Mai usare un IP non verificabile come se fosse reale: lo si
            # scarta e lo si ricorda per il messaggio di errore. Se tra
            # le risposte c'e' anche un IP pubblico reale, e' quello che
            # viene usato; altrimenti il DNS e' "non verificabile".
            if is_cgnat_ip(address):
                if address not in cgnat:
                    cgnat.append(address)
            elif address not in non_global:
                non_global.append(address)
            continue
        item = (family, address)
        if item not in found:
            found.append(item)
    if found:
        # iSH/iPhone: IPv6 spesso irraggiungibile (Errno 113) e ogni
        # tentativo costa un timeout pieno. IPv4 prima, fallback IPv6.
        return _order_addresses(found)
    if cgnat:
        raise UnverifiableDnsError(host, cgnat, cgnat=True)
    if non_global:
        raise UnverifiableDnsError(host, non_global)
    raise HttpSecurityError(f"nessun indirizzo pubblico per {host}")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip
        self._tls_context = context

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)


class HttpClientAdapter:
    """Small HTTP client with SSRF, TLS, redirect and body-size protections."""

    def __init__(
        self,
        timeout: float = 15,
        max_bytes: int = 3_000_000,
        delay: float = 0.4,
        retries: int = 1,
        max_redirects: int = 5,
        retry_delay: float = 1.0,
        proxy: str | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        if timeout <= 0 or max_bytes < 1 or delay < 0 or retries < 0:
            raise ValueError("parametri HTTP non validi")
        if max_redirects < 0 or retry_delay < 0:
            raise ValueError("parametri HTTP non validi")
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.delay = delay
        self.retries = retries
        self.max_redirects = max_redirects
        self.retry_delay = retry_delay
        self._last: dict[str, float] = {}
        # Guardia anti-ricorsione del fallback DoH: durante una risoluzione
        # via DNS-over-HTTPS non si ritenta un secondo fallback DoH.
        self._doh_fallback_active = False
        # Opt-in proxy: spento di default. Se attivo, viene usato solo per
        # gli host di PROXY_ALLOWLIST (vedi commento sopra la allowlist).
        self.proxy_url = _resolve_proxy_url(proxy, environ)
        if self.proxy_url is not None:
            self._proxy_host, self._proxy_port = _parse_proxy_url(self.proxy_url)
        else:
            self._proxy_host, self._proxy_port = None, None

    @property
    def proxy_enabled(self) -> bool:
        """True se il proxy e' stato attivato con opt-in esplicito."""
        return self.proxy_url is not None

    def _proxy_enabled_for(self, host: str) -> bool:
        """True solo con opt-in attivo E host nella allowlist chiusa."""
        return self.proxy_enabled and is_proxy_allowed_host(host)

    def _resolve_via_doh(
        self,
        host: str,
        port: int,
        original: BaseException,
        record_types: tuple[str, ...] = ("A", "AAAA"),
    ) -> list[tuple[int, str]]:
        """Risoluzione DNS-over-HTTPS quando il DNS di sistema non e'
        verificabile (solo CGNAT / non globali).

        La richiesta DoH va a dns.google / cloudflare-dns.com, host in
        allowlist: con proxy attivo passa dal proxy (che risolve il DNS),
        senza mai fidarsi del DNS di sistema. Gli indirizzi ottenuti sono
        comunque validati con ``_public_ip`` prima dell'uso. Se anche DoH
        fallisce, si rilancia l'errore originale (mai un IP falso).
        """
        from .doh import resolve_doh

        if self._doh_fallback_active:
            raise original
        self._doh_fallback_active = True
        try:
            found: list[tuple[int, str]] = []
            last_error = ""
            families = {"A": socket.AF_INET, "AAAA": socket.AF_INET6}
            for record_type in record_types:
                family = families[record_type]
                result = resolve_doh(host, record_type, http=self)
                if not result.ok:
                    last_error = result.error
                    continue
                for address in result.addresses:
                    try:
                        _public_ip(address)
                    except HttpSecurityError:
                        continue
                    item = (family, address)
                    if item not in found:
                        found.append(item)
                if found and record_types == ("A",):
                    return _order_addresses(found)
                if found and any(":" not in ip for _, ip in found):
                    return _order_addresses(found)
            if found:
                return _order_addresses(found)
            raise HttpSecurityError(
                f"{original} Tentativo DNS-over-HTTPS fallito"
                + (f": {last_error}" if last_error else ".")
            )
        finally:
            self._doh_fallback_active = False

    def _read_response(
        self, connection: http.client.HTTPConnection
    ) -> tuple[int, dict[str, str], bytes, list[str]]:
        response = connection.getresponse()
        body = response.read(self.max_bytes + 1)[: self.max_bytes]
        raw_headers = response.getheaders()
        response_headers = {key.lower(): value for key, value in raw_headers}
        cookies = [
            value for key, value in raw_headers if key.lower() == "set-cookie"
        ]
        return response.status, response_headers, body, cookies

    def _fetch_via_proxy(
        self,
        parsed: urllib.parse.SplitResult,
        host: str,
        port: int,
        url: str,
        method: str,
        data: bytes | None,
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, str], bytes, list[str]]:
        """Un hop verso un host in allowlist attraverso il proxy configurato.

        La risoluzione DNS dell'host la fa il proxy, non il client: su reti
        il cui DNS risolve in CGNAT (198.18.x.x) la guardia anti-SSRF
        bloccherebbe altrimenti anche gli host dei provider. La garanzia
        resta la allowlist chiusa (controllata in ``_proxy_enabled_for``):
        qui arriva solo un host esatto di PROXY_ALLOWLIST, mai un target
        fornito dall'utente. L'host del proxy stesso e' configurato
        esplicitamente dall'utente e non passa dal controllo IP pubblico.
        """
        assert self._proxy_host is not None and self._proxy_port is not None
        if parsed.scheme == "https":
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                self._proxy_host,
                self._proxy_port,
                timeout=self.timeout,
                context=ssl.create_default_context(),
            )
            # CONNECT verso l'host di destinazione, poi TLS con SNI
            # dell'host di destinazione (meccanismo standard di http.client).
            connection.set_tunnel(host, port)
            target = urllib.parse.urlunsplit(
                ("", "", parsed.path or "/", parsed.query, "")
            )
        else:
            connection = http.client.HTTPConnection(
                self._proxy_host, self._proxy_port, timeout=self.timeout
            )
            # Per un proxy HTTP in chiaro la request-target e' l'URL assoluto.
            target = url
        try:
            connection.request(method, target, body=data, headers=headers)
            return self._read_response(connection)
        finally:
            connection.close()

    def _throttle(self, host: str) -> None:
        wait = self.delay - (time.monotonic() - self._last.get(host, 0.0))
        if wait > 0:
            time.sleep(wait)
        self._last[host] = time.monotonic()

    @staticmethod
    def _query_url(url: str, params: Mapping[str, object] | None) -> str:
        if not params:
            return url
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.urlencode(params, doseq=True)
        combined = "&".join(part for part in (parsed.query, query) if part)
        return parsed._replace(query=combined).geturl()

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        data: bytes | None = None,
    ) -> HttpResponse:
        request_headers = {"User-Agent": "osintr/1.0", "Accept": "*/*"}
        request_headers.update(headers or {})
        method = method.upper()
        if method not in {"GET", "POST"}:
            raise ValueError("metodo HTTP non supportato")
        attempt = 0
        while True:
            try:
                current = url
                current_method, current_data = method, data
                for hop in range(self.max_redirects + 1):
                    parsed, host, port = _url_parts(current)
                    self._throttle(host)
                    if self._proxy_enabled_for(host):
                        # Hop verso un host in allowlist: passa dal proxy, che
                        # risolve il DNS. La guardia anti-SSRF non si applica
                        # a questo hop perche' l'host e' vincolato alla
                        # allowlist chiusa; resta attiva per tutti gli altri
                        # hop (redirect compresi: il prossimo hop rivaluta
                        # l'host di destinazione da capo).
                        status, response_headers, body, cookies = self._fetch_via_proxy(
                            parsed,
                            host,
                            port,
                            current,
                            current_method,
                            current_data,
                            request_headers,
                        )
                        location = response_headers.get("location")
                        if (
                            status in {301, 302, 303, 307, 308}
                            and location is not None
                        ):
                            current, current_method, current_data = _follow_redirect(
                                current,
                                status,
                                location,
                                current_method,
                                current_data,
                                hop,
                                self.max_redirects,
                            )
                            continue
                        return HttpResponse(
                            current, status, response_headers, body, cookies
                        )
                    try:
                        addresses = _resolve_public(host, port)
                    except UnverifiableDnsError as exc:
                        # DNS di sistema non verificabile: ritenta via
                        # DNS-over-HTTPS SOLO se il problema e' CGNAT
                        # (198.18.0.0/15, artefatto del proxy di egresso:
                        # l'indirizzo reale potrebbe esistere). Un DNS che
                        # risolve in IP privati/loopback resta invece un
                        # blocco SSRF duro, senza toccare il proxy.
                        if not exc.cgnat:
                            raise
                        addresses = self._resolve_via_doh(host, port, exc)
                    if addresses and all(":" in ip for _, ip in addresses):
                        # DNS di sistema solo IPv6: su iSH puo' dare Errno 113.
                        # Cerca un IPv4 reale via DoH A e provalo per primo;
                        # se DoH fallisce restano gli IPv6 originali.
                        try:
                            ipv4 = self._resolve_via_doh(
                                host,
                                port,
                                HttpSecurityError(
                                    f"DNS di {host} ha restituito solo IPv6"
                                ),
                                record_types=("A",),
                            )
                            addresses = _order_addresses(ipv4 + addresses)
                        except HttpSecurityError:
                            pass
                    last_error: BaseException | None = None
                    attempt_errors: list[str] = []
                    technical_errors: list[str] = []
                    for _, ip in addresses:
                        connection: http.client.HTTPConnection | None = None
                        try:
                            # Keep the invariant even when a resolver is
                            # replaced by a test double or future adapter.
                            _public_ip(ip)
                            context = ssl.create_default_context()
                            if parsed.scheme == "https":
                                connection = _PinnedHTTPSConnection(
                                    host, port, ip, self.timeout, context
                                )
                            else:
                                connection = _PinnedHTTPConnection(
                                    host, port, ip, self.timeout
                                )
                            path = urllib.parse.urlunsplit(
                                ("", "", parsed.path or "/", parsed.query, "")
                            )
                            connection.request(
                                current_method,
                                path,
                                body=current_data,
                                headers=request_headers,
                            )
                            status, response_headers, body, cookies = (
                                self._read_response(connection)
                            )
                            connection.close()
                            connection = None
                            location = response_headers.get("location")
                            if (
                                status in {301, 302, 303, 307, 308}
                                and location is not None
                            ):
                                current, current_method, current_data = (
                                    _follow_redirect(
                                        current,
                                        status,
                                        location,
                                        current_method,
                                        current_data,
                                        hop,
                                        self.max_redirects,
                                    )
                                )
                                break
                            return HttpResponse(
                                current, status, response_headers, body, cookies
                            )
                        except (
                            OSError,
                            ssl.SSLError,
                            http.client.HTTPException,
                        ) as exc:
                            last_error = exc
                            family = "IPv6" if ":" in ip else "IPv4"
                            errno = getattr(exc, "errno", None)
                            errno_txt = f" Errno {errno}" if errno is not None else ""
                            reason = str(exc)
                            if isinstance(exc, TimeoutError) or "timed out" in reason.lower():
                                reason = "timeout di connessione"
                            elif getattr(exc, "errno", None) == 113:
                                reason = "host irraggiungibile su questa rete"
                            elif getattr(exc, "errno", None) == 111:
                                reason = "connessione rifiutata"
                            attempt_errors.append(
                                f"{family} {ip}:{errno_txt} {reason}"
                            )
                            technical_errors.append(
                                f"{family} {ip}: {type(exc).__name__}: {exc}"
                            )
                            if connection is not None:
                                connection.close()
                    else:
                        if attempt_errors:
                            raise ConnectionAttemptsError(host, attempt_errors, technical_errors)
                        raise last_error or OSError("connessione non riuscita")
                    continue
                raise HttpSecurityError("limite redirect superato")
            except HttpSecurityError as exc:
                # Messaggio visibile gia' in italiano (la guardia anti-SSRF
                # parla italiano); il testo grezzo resta in error_detail.
                raw = f"security: {exc}"
                return HttpResponse(
                    url,
                    0,
                    {},
                    b"",
                    error=translate_provider_error(None, 0, raw),
                    error_detail=raw,
                )
            except ValueError as exc:
                # es. "Invalid header value b'<chiave>'": il testo dell'eccezione
                # contiene il valore dell'header (chiavi API), non va mai riportato.
                return HttpResponse(
                    url,
                    0,
                    {},
                    b"",
                    error=f"richiesta non valida ({type(exc).__name__}): "
                    "controlla che chiavi API e intestazioni non contengano a capo o spazi",
                )
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                attempt += 1
                if attempt > self.retries:
                    # Errore di rete grezzo (inglese, es. "TimeoutError:
                    # timed out"): il messaggio visibile e' tradotto in
                    # italiano, il testo grezzo resta in error_detail.
                    raw = f"{type(exc).__name__}: {exc}"
                    if isinstance(exc, ConnectionAttemptsError) and exc.technical_attempts:
                        raw += " | " + "; ".join(exc.technical_attempts)
                    visible = (
                        str(exc)
                        if isinstance(exc, ConnectionAttemptsError)
                        else translate_provider_error(None, 0, raw)
                    )
                    return HttpResponse(
                        url,
                        0,
                        {},
                        b"",
                        error=visible,
                        error_detail=raw,
                    )
                if self.retry_delay:
                    time.sleep(self.retry_delay)

    def get(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> HttpResponse:
        return self.request(self._query_url(url, params), "GET", headers)

    def post(
        self,
        url: str,
        data: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
        json: Mapping[str, object] | None = None,
    ) -> HttpResponse:
        if json is not None:
            if data is not None:
                raise ValueError("data e json sono alternativi")
            import json as _json
            data = _json.dumps(json).encode("utf-8")
            headers = {"Content-Type": "application/json", **dict(headers or {})}
        return self.request(self._query_url(url, params), "POST", headers, data)

    def get_json(
        self,
        url: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> object | None:
        response = self.get(url, headers, params)
        if not response.ok:
            return None
        try:
            return response.json()
        except ValueError:
            return None

    def post_json(
        self,
        url: str,
        payload: Mapping[str, object],
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, object] | None = None,
    ) -> object | None:
        request_headers = {"Content-Type": "application/json"}
        request_headers.update(headers or {})
        response = self.post(url, json.dumps(payload).encode("utf-8"), request_headers, params=params)
        if not response.ok:
            return None
        try:
            return response.json()
        except ValueError:
            return None

    def post_form(
        self,
        url: str,
        payload: Mapping[str, object],
        headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        request_headers = {"Content-Type": "application/x-www-form-urlencoded"}
        request_headers.update(headers or {})
        body = urllib.parse.urlencode(payload, doseq=True).encode("utf-8")
        return self.post(url, body, request_headers)


Response = HttpResponse

__all__ = [
    "CGNAT_NETWORK",
    "ConnectionAttemptsError",
    "HttpClientAdapter",
    "HttpResponse",
    "HttpSecurityError",
    "PROXY_ALLOWLIST",
    "PROXY_ENV_VAR",
    "Response",
    "UnverifiableDnsError",
    "_PinnedHTTPConnection",
    "_PinnedHTTPSConnection",
    "_public_ip",
    "_resolve_public",
    "_url_parts",
    "classify_ip",
    "is_cgnat_ip",
    "is_proxy_allowed_host",
    "is_verifiable_ip",
]
