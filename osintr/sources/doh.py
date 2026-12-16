"""Risoluzione DNS-over-HTTPS (DoH) per OSINTR/GeoSintr.

Problema risolto: su questa macchina il resolver DNS di sistema risolve
OGNI host in indirizzi CGNAT 198.18.x.x (proxy di egresso). Quegli IP non
sono gli indirizzi reali dei servizi: nella riscansione di qzxbank.com.br
l'analisi AI li ha trattati come infrastruttura reale ("25 domini su IP
sequenziali" = presunta rete coordinata), una conclusione FALSA — erano
IP del proxy. L'IP reale di qzxbank.com.br e' 93.184.216.34 (Wix).

Regole di questo modulo:
- MAI fidarsi del DNS di sistema: la risoluzione avviene solo via HTTPS
  verso un resolver pubblico (Google, poi Cloudflare come riserva), con
  risposta JSON (``application/dns-json``). Nessuna chiamata a
  ``socket.getaddrinfo`` / ``gethostbyname`` qui dentro.
- Con proxy opt-in attivo (``OSINTR_HTTP_PROXY``) la richiesta DoH passa
  dal proxy: ``dns.google`` e ``cloudflare-dns.com`` sono nella allowlist
  proxy di ``osintr.sources.http_client``. Senza proxy la richiesta va
  diretta (e resta protetta dalla guardia anti-SSRF del client HTTP).
- Gli indirizzi CGNAT (198.18.0.0/15) e in generale non globali vengono
  SCARTATI e segnalati in ``non_verificabili``: non sono mai indirizzi
  reali e non vanno mai analizzati come tali. In ``addresses`` finiscono
  solo indirizzi pubblici verificabili.
- Tutti gli errori sono in italiano chiaro; il testo grezzo del servizio
  resta solo in ``dettaglio_tecnico``.

Uso tipico (nello scanner, via ``HttpClientAdapter`` con proxy)::

    from osintr.sources.doh import resolve_doh
    result = resolve_doh("qzxbank.com.br", "A", http=http)
    result.addresses  # ['93.184.216.34'] — mai 198.18.x.x

Il client HTTP usa questo modulo come fallback automatico: quando il DNS
di sistema restituisce solo indirizzi non verificabili, ``HttpClientAdapter``
ritenta la risoluzione via DoH (vedi ``_resolve_via_doh``).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import append_query, parse_json, response_status, response_text

__all__ = [
    "DOH_PROVIDERS",
    "DOH_RECORD_TYPES",
    "DohResult",
    "doh_lookup",
    "resolve_doh",
    "resolve_domain",
]

#: Resolver DoH pubblici (JSON API ``application/dns-json``), in ordine di
#: preferenza. Google per primo, Cloudflare come riserva se Google fallisce.
DOH_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("Google", "https://dns.google/resolve"),
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
)

#: Tipi di record supportati (codici numerici DNS).
DOH_RECORD_TYPES: Mapping[str, int] = {"A": 1, "AAAA": 28, "MX": 15, "TXT": 16, "NS": 2, "CNAME": 5, "SOA": 6, "DS": 43, "DNSKEY": 48, "CAA": 257}

_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$"
)

# Errori DNS (campo "Status" della risposta JSON, RFC 8484 / codici DNS).
_DNS_STATUS_IT = {
    0: "nessun errore",
    1: "errore di formato della richiesta",
    2: "errore del server DNS",
    3: "dominio inesistente (NXDOMAIN)",
    4: "funzione non implementata dal resolver",
    5: "richiesta rifiutata dal resolver",
}


@dataclass
class DohResult:
    """Esito di una risoluzione DNS-over-HTTPS."""

    domain: str
    record_type: str
    #: Solo indirizzi pubblici reali e verificabili (mai CGNAT).
    addresses: list[str] = field(default_factory=list)
    #: Indirizzi scartati perche' non verificabili (CGNAT o non globali).
    non_verificabili: list[str] = field(default_factory=list)
    provider: str = ""
    error: str = ""
    dettaglio_tecnico: str = ""
    #: True per NXDOMAIN/nessun record: risposta definitiva, non guasto rete.
    definitive: bool = False
    #: True quando il resolver ha risposto in modo definitivo che il
    #: record non esiste (NXDOMAIN o nessuna Answer): assenza, non guasto.
    no_record: bool = False

    @property
    def ok(self) -> bool:
        return not self.error and bool(self.addresses)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "dominio": self.domain,
            "tipo_record": self.record_type,
            "indirizzi": list(self.addresses),
            "fonte": f"DNS-over-HTTPS ({self.provider})" if self.provider else "DNS-over-HTTPS",
            "status": "ok" if self.ok else "error",
        }
        if self.non_verificabili:
            data["indirizzi_non_verificabili"] = list(self.non_verificabili)
            data["_nota"] = (
                "Gli indirizzi non verificabili (CGNAT 198.18.0.0/15 o non "
                "globali) NON sono gli indirizzi reali del dominio: su reti "
                "con proxy di egresso il DNS di sistema li restituisce al "
                "posto degli indirizzi veri. Sono stati scartati, non analizzati."
            )
        if self.error:
            data["error"] = self.error
        if self.dettaglio_tecnico:
            data["dettaglio_tecnico"] = self.dettaglio_tecnico
        return data


def _clean_domain(domain: Any) -> str:
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("dominio vuoto: indica un nome di dominio")
    cleaned = domain.strip().lower().rstrip(".")
    try:
        cleaned = cleaned.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"dominio non valido: {domain!r}") from exc
    if not _DOMAIN_RE.match(cleaned):
        raise ValueError(f"dominio non valido: {domain!r}")
    return cleaned


def _split_answers(payload: Mapping[str, Any], record_type: str) -> tuple[list[str], list[str]]:
    """(indirizzi verificabili, indirizzi non verificabili) dalla risposta DoH."""
    wanted = DOH_RECORD_TYPES[record_type]
    ok: list[str] = []
    bad: list[str] = []
    answers = payload.get("Answer", [])
    if not isinstance(answers, list):
        return ok, bad
    for entry in answers:
        if not isinstance(entry, Mapping):
            continue
        if entry.get("type") != wanted:
            continue
        value = str(entry.get("data", "")).strip()
        if record_type == "TXT":
            # Chunk TXT DoH: '"parte1" "parte2"' = un unico record.
            value = value.replace('" "', "").strip('"')
        if not value:
            continue
        if record_type not in ("A", "AAAA", "CNAME"):
            if value not in ok:
                ok.append(value)
            continue
        if record_type == "CNAME":
            host = value.rstrip(".").lower()
            if _DOMAIN_RE.match(host) and host not in ok:
                ok.append(host)
            continue
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if ip.is_global and ip not in ipaddress.ip_network("198.18.0.0/15"):
            if value not in ok:
                ok.append(value)
        elif value not in bad:
            bad.append(value)
    return ok, bad


def _doh_request(
    http: HttpClient, provider_name: str, base_url: str, domain: str, record_type: str
) -> DohResult:
    """Una risoluzione DoH verso un singolo provider."""
    url = append_query(
        base_url,
        {"name": domain, "type": DOH_RECORD_TYPES[record_type]},
    )
    response = http.get(url, headers={"Accept": "application/dns-json"})
    status = response_status(response)
    if status == 0:
        raw = getattr(response, "error_detail", "") or getattr(response, "error", "") or response_text(response)
        return DohResult(
            domain,
            record_type,
            provider=provider_name,
            error=(
                f"Il resolver DNS-over-HTTPS {provider_name} non è raggiungibile "
                "(rete o timeout): controlla la connessione e riprova più tardi."
            ),
            dettaglio_tecnico=str(raw)[:300],
        )
    if not 200 <= status < 300:
        raw = response_text(response)[:300]
        return DohResult(
            domain,
            record_type,
            provider=provider_name,
            error=(
                f"Il resolver DNS-over-HTTPS {provider_name} ha risposto con "
                f"errore HTTP {status}: riprova più tardi."
            ),
            dettaglio_tecnico=raw,
        )
    try:
        payload = parse_json(response)
    except ValueError as exc:
        return DohResult(
            domain,
            record_type,
            provider=provider_name,
            error=(
                f"Risposta non valida dal resolver DNS-over-HTTPS {provider_name}: "
                "il servizio ha restituito dati illeggibili."
            ),
            dettaglio_tecnico=str(exc),
        )
    if not isinstance(payload, Mapping):
        return DohResult(
            domain,
            record_type,
            provider=provider_name,
            error=(
                f"Risposta non valida dal resolver DNS-over-HTTPS {provider_name}: "
                "atteso un oggetto JSON."
            ),
        )
    dns_status = payload.get("Status", 0)
    if dns_status != 0:
        spiegazione = _DNS_STATUS_IT.get(int(dns_status), f"errore DNS {dns_status}")
        return DohResult(
            domain,
            record_type,
            provider=provider_name,
            error=(
                f"Risoluzione DNS-over-HTTPS di {domain} fallita ({provider_name}): "
                f"{spiegazione}."
            ),
            dettaglio_tecnico=f"DoH Status={dns_status}",
            definitive=(int(dns_status) == 3),
            no_record=(int(dns_status) == 3),
        )
    addresses, non_verificabili = _split_answers(payload, record_type)
    if not addresses:
        if non_verificabili:
            return DohResult(
                domain,
                record_type,
                non_verificabili=non_verificabili,
                provider=provider_name,
                error=(
                    f"Il DNS-over-HTTPS per {domain} ha restituito solo indirizzi "
                    "non verificabili (CGNAT 198.18.0.0/15 o non globali): "
                    "l'indirizzo reale non è verificabile da questa rete."
                ),
                dettaglio_tecnico=f"DoH Answer non verificabili: {', '.join(non_verificabili)}",
                definitive=True,
            )
        return DohResult(
            domain,
            record_type,
            provider=provider_name,
            error=(
                f"Nessun record {record_type} trovato via DNS-over-HTTPS per "
                f"{domain} ({provider_name})."
            ),
            definitive=True,
            no_record=True,
        )
    return DohResult(
        domain,
        record_type,
        addresses=addresses,
        non_verificabili=non_verificabili,
        provider=provider_name,
    )


def resolve_doh(
    domain: str,
    record_type: str = "A",
    http: HttpClient | None = None,
    *,
    provider: str | None = None,
) -> DohResult:
    """Risolve ``domain`` via DNS-over-HTTPS (Google, poi Cloudflare).

    Restituisce solo indirizzi pubblici reali in ``addresses``; gli
    indirizzi CGNAT/non globali finiscono in ``non_verificabili`` e non
    vengono mai trattati come reali. Senza ``http`` ne viene creato uno
    nuovo (legge ``OSINTR_HTTP_PROXY`` dall'ambiente come gli altri
    client). Con ``provider="Google"`` o ``"Cloudflare"`` si forza un
    solo resolver; altrimenti si prova Google e, se fallisce, Cloudflare.
    """
    try:
        cleaned = _clean_domain(domain)
    except ValueError as exc:
        return DohResult(
            str(domain or ""), str(record_type or "A").upper(), error=str(exc)
        )
    tipo = str(record_type or "A").upper()
    if tipo not in DOH_RECORD_TYPES:
        return DohResult(cleaned, tipo, error=f"tipo di record non supportato: {tipo!r} (supportati: A, AAAA, MX, TXT, NS, CNAME, SOA, DS, DNSKEY, CAA)")
    if http is None:
        from .http_client import HttpClientAdapter

        http = HttpClientAdapter()
    providers = DOH_PROVIDERS
    if provider is not None:
        wanted = provider.strip().lower()
        providers = tuple(p for p in DOH_PROVIDERS if p[0].lower() == wanted)
        if not providers:
            return DohResult(
                cleaned, tipo, error=f"provider DNS-over-HTTPS sconosciuto: {provider!r}"
            )
    last: DohResult | None = None
    for name, base_url in providers:
        result = _doh_request(http, name, base_url, cleaned, tipo)
        if result.ok:
            return result
        last = result
        # NXDOMAIN o "solo non verificabili" sono risposte definitive del
        # resolver: inutile provare l'altro provider. Errori di rete/HTTP
        # invece giustificano il passaggio alla riserva.
        if result.no_record or "solo indirizzi" in result.error:
            return result
    if last is not None:
        return last
    return DohResult(cleaned, tipo, error="nessun resolver DNS-over-HTTPS disponibile")


def resolve_domain(domain: str, http: HttpClient | None = None) -> DohResult:
    """Scorciatoia: record A di ``domain`` via DNS-over-HTTPS."""
    return resolve_doh(domain, "A", http)


def doh_lookup(domain: str, http: HttpClient | None = None) -> dict[str, Any]:
    """Risoluzione DoH (record A) come dict serializzabile in JSON."""
    return resolve_domain(domain, http).to_dict()
