"""Passive infrastructure source adapters.

This module owns the provider-specific URLs and parsing for infrastructure
sources.  Network access is performed only through ``HttpClient``; WHOIS uses
the injected ``ProcessRunner`` and DNS/TLS primitives are injectable so tests
never need the public Internet.
"""

from __future__ import annotations
from osintr.analysis.html_text import html_to_text

import copy
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Mapping, Sequence, cast

from ..analysis.redflags import analyze_content_red_flags
from ..analysis.content import (
    detect_technologies,
    extract_company_ids,
    extract_crypto_addresses,
    extract_emails_clean,
    extract_generator_meta,
    extract_phone_numbers,
    extract_social_media_links,
    extract_spf_ips,
    generate_domain_permutations,
    is_junk_email,
    parse_robots,
)
from ..ports.http import HttpClient
from ..ports.processes import ProcessRunner
from ._common import (
    SourceResult,
    degraded_result,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    response_status,
    response_text,
    service_message,
    skipped_result,
)
from .process_runner import SubprocessRunner
from ..infrastructure.favicon import favicon_hash
from ..infrastructure.network import greynoise_check
from .abusech import AbuseChConfig, AbuseChSource
from .arcticshift import ArcticShiftConfig, ArcticShiftSource
from .bitcoin import BitcoinConfig, BitcoinSource
from .breach import LeakCheckConfig, LeakCheckSource
from .crtsh import CrtShConfig, CrtShSource
from .explorers import (
    BscScanConfig,
    BscScanSource,
    TronScanConfig,
    TronScanSource,
)
from .geoint import MapillaryConfig, MapillarySource
from .gleif import GleifConfig, GleifSource
from .hackertarget import HackerTargetConfig, HackerTargetSource
from .hudsonrock import HudsonRockConfig, HudsonRockSource
from .hunter import HunterConfig, HunterSource
from .icij import IcijConfig, IcijSource
from .ais import AisConfig, AisSource
from .edgar import EdgarConfig, EdgarSource
from .kev_epss import KevEpssConfig, KevEpssSource
from .opencellid import OpenCellIdConfig, OpenCellIdSource
from .opensky import OpenSkyConfig, OpenSkySource
from .otx import OTXConfig, OTXSource
from .statistics import StatisticsConfig, StatisticsSource
from .ripestat import RipeStatConfig, RipeStatSource
from .regulators import RegulatorsConfig, RegulatorsSource
from .portugal_registry import (
    PortugalRegistryConfig,
    PortugalRegistrySource,
)
from .securitytrails import SecurityTrailsConfig, SecurityTrailsSource
from .urlscan import UrlscanConfig, UrlscanSources
from .archived_homepage import archived_homepage as _archived_homepage
from .virustotal import VirusTotalConfig, VirusTotalSource


DEFAULT_HEADERS = {"User-Agent": "osintr/1.0", "Accept": "*/*"}
DNS_RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA")
DnsResolver = Callable[[str, str, float], Sequence[str]]
TlsProbe = Callable[[str, float], Mapping[str, Any]]
ZoneTransferProbe = Callable[[str, str, float], Sequence[str]]
HostResolver = Callable[[str], str]


@dataclass(frozen=True)
class InfrastructureConfig:
    """Provider settings; secrets are passed explicitly, never read globally."""

    whois_timeout: float = 15.0
    dns_timeout: float = 8.0
    http_timeout: float = 8.0
    nvd_max_results: int = 5
    nvd_delay: float = 0.0
    abuseipdb_api_key: str | None = None
    censys_api_token: str | None = None
    netlas_api_key: str | None = None
    shodan_api_key: str | None = None
    virustotal_api_key: str | None = None
    otx_api_key: str | None = None
    urlscan_api_key: str | None = None
    greynoise_api_key: str | None = None
    abusech_api_key: str | None = None
    securitytrails_api_key: str | None = None
    etherscan_api_key: str | None = None
    tronscan_api_key: str | None = None
    mapillary_api_key: str | None = None
    hunter_api_key: str | None = None
    opencellid_api_key: str | None = None
    user_agent: str = "osintr/1.0"


def _headers(
    config: InfrastructureConfig, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    result = dict(DEFAULT_HEADERS)
    result["User-Agent"] = config.user_agent
    result.update(extra or {})
    return result


def _doh_client() -> HttpClient:
    """Client HTTP a timeout breve per il fallback DoH del resolver.

    La risoluzione DNS non deve mai bloccare una scansione per decine di
    secondi: 5 s senza retry per provider bastano su una rete sana e
    limitano il danno su reti che intercettano il TCP diretto. Nessun
    ritardo tra richieste: il resolver puo' fare decine di lookup in
    serie (es. varianti di dominio) e il throttling accumulato
    rallenterebbe la scansione senza proteggere nulla.
    """
    from .http_client import HttpClientAdapter

    return HttpClientAdapter(timeout=5, retries=0, delay=0)


# Salvavita (circuit breaker) per il fallback DoH del resolver: se il
# trasporto DoH non e' raggiungibile (rete che intercetta il TCP diretto,
# proxy assente, ...), non ha senso riprovare per ogni variante di dominio
# — una scansione di permutazioni farebbe decine di tentativi lenti. Dopo
# un fallimento di trasporto il fallback resta spento per 120 s; le
# risposte del DNS di sistema tornano come prima (e i controlli a valle le
# segnalano come non verificabili). Un fallimento DNS definitivo
# (es. NXDOMAIN) non fa scattare il salvavita: e' una risposta, non un
# guasto di rete.
_DOH_BROKEN_UNTIL = 0.0
_DOH_BROKEN_TTL_S = 120.0


def _doh_circuit_open() -> bool:
    return time.monotonic() < _DOH_BROKEN_UNTIL


def _note_doh_outcome(result: Any | None, *, exc: bool = False) -> None:
    global _DOH_BROKEN_UNTIL
    error = ""
    if result is not None:
        error = getattr(result, "error", "") or ""
    if exc or (isinstance(error, str) and "non è raggiungibile" in error):
        _DOH_BROKEN_UNTIL = time.monotonic() + _DOH_BROKEN_TTL_S


def _public_answers_or_doh(
    domain: str, record_type: str, answers: Sequence[str]
) -> Sequence[str]:
    """Se il DNS di sistema restituisce solo indirizzi non globali (es. il
    CGNAT 198.18.0.0/15 del proxy di egresso), riprova via DoH e usa gli
    indirizzi pubblici reali. Se DoH fallisce, restituisce le risposte
    originali: i controlli a valle (guardia anti-SSRF, verdetto) le
    segnalano come non verificabili invece di analizzarle come reali."""
    if record_type not in ("A", "AAAA") or not answers:
        return answers
    try:
        parsed = [ipaddress.ip_address(answer) for answer in answers]
    except ValueError:
        return answers
    if all(item.is_global for item in parsed):
        return answers
    if _doh_circuit_open():
        return answers
    try:
        from .doh import resolve_doh

        result = resolve_doh(domain, record_type, http=_doh_client())
    except Exception:
        _note_doh_outcome(None, exc=True)
        return answers
    _note_doh_outcome(result)
    if result.addresses:
        return tuple(result.addresses)
    return answers


def _default_dns_resolver(
    domain: str, record_type: str, timeout: float
) -> Sequence[str]:
    # dnspython se presente (record MX/TXT/NS/CNAME formattati bene),
    # altrimenti fallback storico: solo A dal sistema + DoH anti-CGNAT.
    from ..optional_libs import dns_records

    records = dns_records(domain, record_type, timeout)
    if records is None:
        if record_type == "A":
            return _public_answers_or_doh(
                domain, record_type, (socket.gethostbyname(domain),)
            )
        # Senza dnspython un record MX/TXT/CAA vuoto sarebbe una falsa
        # assenza: fallback DoH gratuito, errore onesto se irraggiungibile.
        if _doh_circuit_open():
            raise OSError("dnspython assente e fallback DoH temporaneamente non raggiungibile")
        try:
            from .doh import resolve_doh
            result = resolve_doh(domain, record_type, http=_doh_client())
        except Exception as exc:
            _note_doh_outcome(None, exc=True)
            raise OSError(f"dnspython assente e fallback DoH fallito: {exc}") from exc
        _note_doh_outcome(result)
        if result.addresses:
            return tuple(result.addresses)
        if result.no_record:
            return ()
        raise OSError(result.error or "fallback DoH non riuscito")
    return _public_answers_or_doh(domain, record_type, tuple(records))


def _is_tls_timeout(exc: BaseException) -> bool:
    text = str(exc).lower()
    return isinstance(exc, (TimeoutError, socket.timeout)) or any(
        marker in text
        for marker in ("timed out", "timeout", "handshake operation")
    )


def _tls_attempt(domain: str, ip: str, timeout: float) -> Mapping[str, Any]:
    parsed_ip = ipaddress.ip_address(ip)
    if not parsed_ip.is_global:
        raise OSError(f"destinazione TLS non consentita: {ip}")
    context = ssl.create_default_context()
    with socket.create_connection((ip, 443), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=domain) as connection:
            certificate = cast(Mapping[str, Any], connection.getpeercert())
    return {
        "issuer": dict(item[0] for item in certificate.get("issuer", [])),
        "subject": dict(item[0] for item in certificate.get("subject", [])),
        "not_before": certificate.get("notBefore"),
        "not_after": certificate.get("notAfter"),
        "san_domains": [
            value
            for key, value in certificate.get("subjectAltName", [])
            if key == "DNS"
        ],
        "ip": ip,
        "famiglia_ip": "IPv6" if parsed_ip.version == 6 else "IPv4",
    }


def _default_tls_probe(domain: str, timeout: float) -> Mapping[str, Any]:
    """Certificato TLS con fallback di famiglia IP su timeout.

    Primo tentativo sull'IP risolto (consapevole del CGNAT, DoH come
    riserva). Solo se va in timeout si prova l'altra famiglia
    (IPv4->AAAA, IPv6->A) con timeout ridotto: un handshake lento su
    una famiglia non deve perdere la sezione TLS se l'altra risponde.
    Errori non-timeout (rifiuto, certificato non valido) NON si
    riprovano su altri IP e nessun campo del certificato viene
    inventato: o arriva dal server o la fonte va in errore dichiarato.
    """
    ip = _default_host_resolver(domain)
    try:
        return _tls_attempt(domain, ip, timeout)
    except Exception as exc:
        if not _is_tls_timeout(exc):
            raise
        first_exc = exc
    # Timeout: cerca indirizzi dell'altra famiglia (solo globali).
    try:
        version = ipaddress.ip_address(ip).version
    except ValueError:
        version = 4
    other_type = "AAAA" if version == 4 else "A"
    other_family = "IPv6" if version == 4 else "IPv4"
    try:
        candidates = [
            str(value).strip()
            for value in _default_dns_resolver(
                domain, other_type, min(timeout, 5.0)
            )
        ]
    except Exception:
        candidates = []
    tried: list[str] = []
    for candidate in candidates:
        if candidate == ip or candidate in tried:
            continue
        try:
            if not ipaddress.ip_address(candidate).is_global:
                continue
        except ValueError:
            continue
        tried.append(candidate)
        try:
            return _tls_attempt(
                domain, candidate, max(2.0, min(timeout, 5.0))
            )
        except Exception:
            continue
    if tried:
        raise TimeoutError(
            f"handshake TLS in timeout su {ip} e anche su {other_family} "
            f"({', '.join(tried)}): certificato non ottenuto"
        ) from first_exc
    raise TimeoutError(
        f"handshake TLS in timeout su {ip}; nessun indirizzo "
        f"{other_family} pubblico disponibile per il fallback: "
        "certificato non ottenuto"
    ) from first_exc


def _default_zone_transfer(
    nameserver: str, domain: str, timeout: float
) -> Sequence[str]:
    import dns.query
    import dns.zone

    address = socket.gethostbyname(nameserver)
    if not ipaddress.ip_address(address).is_global:
        raise OSError(f"nameserver non pubblico: {address}")
    zone = dns.zone.from_xfr(
        dns.query.xfr(address, domain, timeout=timeout, lifetime=timeout + 5)
    )
    return sorted(str(name) for name in zone.nodes.keys())


def _default_host_resolver(host: str) -> str:
    ip = socket.gethostbyname(host)
    try:
        if ipaddress.ip_address(ip).is_global:
            return ip
    except ValueError:
        return ip
    # Indirizzo non globale (es. CGNAT del proxy di egresso): mai fidarsi
    # di un IP finto. Riprova via DoH; se fallisce, errore onesto invece
    # di un indirizzo sbagliato (i chiamanti gestiscono OSError).
    if _doh_circuit_open():
        raise OSError(
            f"IP non verificabile per {host}: il DNS restituisce solo "
            "indirizzi non globali"
        )
    try:
        from .doh import resolve_domain

        result = resolve_domain(host, http=_doh_client())
    except Exception as exc:
        _note_doh_outcome(None, exc=True)
        raise OSError(f"IP non verificabile per {host}: {exc}") from exc
    _note_doh_outcome(result)
    if result.addresses:
        return result.addresses[0]
    raise OSError(
        f"IP non verificabile per {host}: il DNS restituisce solo "
        "indirizzi non globali"
    )


_WHOIS_RECORD_KEYS = (
    "domain",
    "domain name",
    "registrar",
    "created",
    "creation date",
    "owner",
    "person",
    "registrant",
    "expiry",
    "registry expiry date",
    "nserver",
    "status",
)


def _looks_like_whois_record(text: str) -> bool:
    """True se il testo sembra un record WHOIS (non un messaggio di errore
    o di blocco della sandbox finito sullo stdout del binario).

    Un record WHOIS ha righe ``chiave: valore`` con chiavi note, oppure
    righe di commento che iniziano con ``%`` (registro .br). Un testo
    senza nessuna di queste righe non e' un record: archiviarlo come tale
    inquinerebbe correlazioni e verdetto con dati falsi.
    """
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("%"):
            return True
        key, _, value = stripped.partition(":")
        if value.strip() and key.strip().lower() in _WHOIS_RECORD_KEYS:
            return True
    return False


def _cpe23(value: str) -> str:
    """NVD accetta solo CPE 2.3: converte l'URI 2.2 ('cpe:/a:vendor:prodotto')."""
    if value.startswith("cpe:/"):
        parts = value[5:].split(":")
        parts += ["*"] * (11 - len(parts))
        return "cpe:2.3:" + ":".join(p or "*" for p in parts[:11])
    return value


# Testo visibile persistito per intero (limite alto): il campione HTML di
# 200 caratteri non basta a ricostruire offline i finding di sito (soggetto
# giuridico, analisi economica/JS), che richiedono il testo della pagina.
VISIBLE_TEXT_MAX = 20000


def _visible_text(html: str) -> str:
    """Testo visibile di una pagina (senza tag/script/style), normalizzato."""
    text = html_to_text(html)
    return re.sub(r"\s+", " ", text).strip()[:VISIBLE_TEXT_MAX]


def _source_http_error(source_id: str, response: Any) -> SourceResult[Any] | None:
    return http_failure(source_id, response)


@dataclass
class InfrastructureSources:
    """Concrete passive infrastructure providers behind the common ports."""

    http: HttpClient
    process_runner: ProcessRunner | None = None
    dns_resolver: DnsResolver = _default_dns_resolver
    tls_probe: TlsProbe = _default_tls_probe
    zone_transfer_probe: ZoneTransferProbe = _default_zone_transfer
    host_resolver: HostResolver = _default_host_resolver
    config: InfrastructureConfig = field(default_factory=InfrastructureConfig)
    # Stato per-scansione (v0.16.0): reverse_ip e hackertarget_reverse_ip
    # sono la stessa API HackerTarget e devono condividere cache/lock,
    # altrimenti la quota gratuita si consuma due volte. GreyNoise/TLS
    # riusano l'esito gia' ottenuto se lo scanner riprova la fonte su
    # errore transitorio: niente seconda chiamata/quota, riuso dichiarato.
    _hackertarget: HackerTargetSource | None = field(
        default=None, init=False, repr=False
    )
    _hackertarget_http_id: int = field(default=0, init=False, repr=False)
    _greynoise_cache: dict[str, SourceResult[dict[str, Any]]] = field(
        default_factory=dict, init=False, repr=False
    )
    _tls_cache: dict[str, SourceResult[dict[str, Any]]] = field(
        default_factory=dict, init=False, repr=False
    )
    _slow_lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False
    )
    _key_locks: dict[str, list[Any]] = field(
        default_factory=dict, init=False, repr=False
    )

    def __post_init__(self) -> None:
        if self.process_runner is None:
            self.process_runner = SubprocessRunner()

    @contextmanager
    def _singleflight(self, key: str) -> Iterator[None]:
        """Una sola esecuzione per chiave; chiavi diverse in parallelo."""
        with self._slow_lock:
            entry = self._key_locks.get(key)
            if entry is None:
                entry = [threading.Lock(), 0]
                self._key_locks[key] = entry
            entry[1] += 1
            lock = entry[0]
        try:
            with lock:
                yield
        finally:
            with self._slow_lock:
                entry[1] -= 1
                if entry[1] <= 0:
                    self._key_locks.pop(key, None)

    def _hackertarget_source(self) -> HackerTargetSource:
        with self._slow_lock:
            if (
                self._hackertarget is None
                or self._hackertarget_http_id != id(self.http)
            ):
                self._hackertarget = HackerTargetSource(
                    self.http, HackerTargetConfig()
                )
                self._hackertarget_http_id = id(self.http)
            return self._hackertarget

    def whois(self, domain: str) -> SourceResult[dict[str, Any]]:
        source_id = "whois"
        if not domain.strip():
            return error_result(source_id, "dominio vuoto")
        runner = self.process_runner
        if runner is None:
            return error_result(source_id, "ProcessRunner non configurato")
        result = runner.run(
            ["whois", domain], timeout=self.config.whois_timeout, label=source_id
        )
        stdout = result.stdout.strip()
        # like the legacy tool: whois often exits non-zero but still prints the record
        if (result.ok or (stdout and not result.timed_out and result.error is None)) and _looks_like_whois_record(
            stdout
        ):
            return ok_result(source_id, {"raw": stdout[:4000]})
        # Il binario non ha risposto (porta 43 bloccata o binario assente)
        # oppure ha restituito un testo che non e' un record WHOIS (es. il
        # messaggio di blocco della sandbox di rete): mai archiviarlo come
        # record valido. Riprova via RDAP su HTTPS prima di arrendersi. Il
        # testo grezzo e' in formato WHOIS classico cosi' i parser
        # esistenti (proprietario, data di registrazione) continuano a
        # funzionare.
        fallback = self._whois_rdap_fallback(domain)
        if fallback is not None:
            return fallback
        message = result.error or result.stderr.strip() or result.status
        if stdout and not _looks_like_whois_record(stdout):
            message = (
                "risposta WHOIS non riconoscibile (il servizio ha restituito "
                "un testo che non sembra un record WHOIS)"
            )
        if result.timed_out:
            message = f"timeout WHOIS dopo {self.config.whois_timeout}s"
        return error_result(
            source_id, message, metadata={"process_status": result.status}
        )

    def _whois_rdap_fallback(
        self, domain: str
    ) -> SourceResult[dict[str, Any]] | None:
        """WHOIS via RDAP (``rdap.org``, HTTPS) quando il binario ``whois``
        non risponde. Restituisce ``None`` se anche RDAP fallisce: il
        chiamante segnala allora l'errore originale. Il registrante puo'
        essere oscurato dal registro (es. LGPD per i .br): in quel caso
        il proprietario resta assente e non viene inventato."""
        try:
            response = get_response(
                self.http,
                f"https://rdap.org/domain/{domain}",
                headers=_headers(self.config),
            )
        except Exception:
            return None
        if http_failure("whois", response, data={"domain": domain}) is not None:
            return None
        try:
            payload = parse_json(response)
            if not isinstance(payload, dict):
                return None
        except ValueError:
            return None
        events = {
            event.get("eventAction"): event.get("eventDate")
            for event in payload.get("events", [])
            if isinstance(event, dict)
        }
        registrar: str | None = None
        owner: str | None = None
        nameservers = [
            item.get("ldhName")
            for item in payload.get("nameservers", [])
            if isinstance(item, dict) and item.get("ldhName")
        ]
        for entity in payload.get("entities", []) or []:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles", []) or []
            card = (entity.get("vcardArray") or [None, []])[1]
            fn = next(
                (
                    item[3]
                    for item in card
                    if isinstance(item, list) and len(item) > 3 and item[0] == "fn"
                ),
                None,
            )
            if "registrar" in roles and fn:
                registrar = str(fn)
            if "registrant" in roles and fn:
                owner = str(fn)

        def _date(value: Any) -> str:
            match = re.match(r"(\d{4})-(\d{2})-(\d{2})", str(value or ""))
            if match:
                return f"{match.group(1)}-{match.group(2)}-{match.group(3)}"
            return str(value or "")

        lines = [
            f"domain: {domain}",
            "fonte: RDAP (rdap.org) - fallback, il binario whois non ha risposto",
        ]
        if registrar:
            lines.append(f"registrar: {registrar}")
        if owner:
            lines.append(f"owner: {owner}")
            lines.append(f"person: {owner}")
        if events.get("registration"):
            lines.append(f"created: {_date(events['registration'])}")
        if events.get("expiration"):
            lines.append(f"expires: {_date(events['expiration'])}")
        for nameserver in nameservers:
            lines.append(f"nserver: {nameserver}")
        return ok_result(
            "whois",
            {
                "raw": "\n".join(lines),
                "fonte": "rdap",
                "registrar": registrar,
                "owner": owner,
            },
            raw=payload,
        )

    def dns(self, domain: str) -> SourceResult[dict[str, Any]]:
        source_id = "dns"
        records: dict[str, list[str]] = {}
        for record_type in DNS_RECORD_TYPES:
            try:
                records[record_type] = list(
                    self.dns_resolver(domain, record_type, self.config.dns_timeout)
                )
            except (TimeoutError, socket.timeout) as exc:
                return error_result(
                    source_id, f"DNS {record_type}: timeout: {exc}", data=records
                )
            except OSError as exc:
                return error_result(
                    source_id, f"DNS {record_type}: {exc}", data=records
                )
            except Exception:
                # NXDOMAIN/NoAnswer and equivalent resolver-specific exceptions
                # mean no record for that type, matching the legacy shape.
                records[record_type] = []
        return ok_result(source_id, records)

    def certificate_transparency(self, domain: str) -> SourceResult[dict[str, Any]]:
        source_id = "certificate_transparency"
        for attempt in range(3):
            response = get_response(
                self.http,
                "https://crt.sh/",
                headers=_headers(self.config),
                params={"q": f"%.{domain}", "output": "json"},
            )
            status = response_status(response)
            if 0 < status < 500:
                break  # crt.sh risponde spesso 502/503 a carico alto: si riprova
            if attempt < 2:
                time.sleep(3.0 * (attempt + 1))
        if response_status(response) == 404:
            return error_result(
                source_id,
                "crt.sh non ha certificati per questo nome (o il servizio non "
                "è raggiungibile): riprova più tardi",
            )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            names: set[str] = set()
            if not isinstance(payload, list):
                raise ValueError("payload CT non è una lista")
            for entry in payload:
                if not isinstance(entry, Mapping):
                    continue
                for value in str(entry.get("name_value", "")).splitlines():
                    name = value.strip().lower()
                    if name and "*" not in name:
                        names.add(name)
            data = {"subdomains": sorted(names), "count": len(names)}
            return ok_result(source_id, data, raw=payload)
        except (TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def wayback(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Ultimo snapshot + sintesi CDX homepage, copertura dichiarata.

        Errore di una sola API = degraded con dati parziali, mai
        "nessuno snapshot". Assenza solo se entrambe rispondono e non
        trovano catture homepage utilizzabili.
        """
        source_id = "wayback"
        result: dict[str, Any] = {
            "latest_snapshot": {},
            "sample_history": [],
            "has_any_snapshot": False,
            "coverage": "unknown",
            "archive_history": {},
        }
        errors: list[str] = []
        available_ok = False
        cdx_ok = False
        available = get_response(
            self.http,
            "https://archive.org/wayback/available",
            headers=_headers(self.config),
            params={"url": domain},
        )
        if 200 <= response_status(available) < 300:
            try:
                payload = parse_json(available) if response_text(available).strip() else {}
                closest = (
                    payload.get("archived_snapshots", {}).get("closest", {})
                    if isinstance(payload, Mapping)
                    else {}
                )
                if not isinstance(closest, Mapping):
                    raise ValueError("closest non oggetto")
                available_ok = True
                if closest.get("available") in (True, "true", "True", 1):
                    snapshot_url = str(closest.get("url") or "")
                    parsed = urllib.parse.urlsplit(snapshot_url)
                    match = re.search(r"/web/(\d{14})(?:id_)?/(https?://.+)$", snapshot_url)
                    timestamp = str(closest.get("timestamp") or "")[:14]
                    original = match.group(2) if match else ""
                    original_host = (
                        urllib.parse.urlsplit(original).hostname or ""
                    ).lower().rstrip(".")
                    valid = (
                        parsed.hostname in {"web.archive.org", "wayback.archive-it.org"}
                        and match is not None
                        and timestamp == match.group(1)
                        and original_host in {domain, f"www.{domain}"}
                        and urllib.parse.urlsplit(original).path in {"", "/"}
                        and str(closest.get("status") or "200") == "200"
                    )
                    if valid:
                        try:
                            at = datetime.strptime(timestamp, "%Y%m%d%H%M%S").replace(
                                tzinfo=timezone.utc
                            )
                        except ValueError:
                            valid = False
                        else:
                            if at > datetime.now(timezone.utc) + timedelta(days=1):
                                valid = False
                    if valid:
                        result["latest_snapshot"] = {
                            "available": True,
                            "url": snapshot_url,
                            "timestamp": timestamp,
                            "status": "200",
                            "original_url": urllib.parse.urlunsplit(
                                (
                                    urllib.parse.urlsplit(original).scheme,
                                    original_host,
                                    "/",
                                    "",
                                    "",
                                )
                            ),
                        }
                    else:
                        errors.append("available: snapshot non valido per la homepage")
            except (AttributeError, TypeError, ValueError) as exc:
                errors.append(f"available: {exc}")
                result["_available_api_error"] = str(exc)
        else:
            message = f"available: HTTP {response_status(available)}"
            errors.append(message)
            result["_available_api_error"] = message

        cdx = get_response(
            self.http,
            "https://web.archive.org/cdx/search/cdx",
            headers=_headers(self.config),
            params={
                "url": f"{domain}/",
                "output": "json",
                "fl": "timestamp,original,statuscode,mimetype,digest",
                "filter": ["statuscode:200", "mimetype:text/html"],
                "collapse": "digest",
                "limit": 1000,
            },
        )
        captures: list[dict[str, Any]] = []
        if 200 <= response_status(cdx) < 300:
            try:
                payload = parse_json(cdx) if response_text(cdx).strip() else []
                if not isinstance(payload, list):
                    raise ValueError("CDX non lista")
                rows = (
                    payload[1:]
                    if payload and isinstance(payload[0], list)
                    and payload[0] and payload[0][0] == "timestamp"
                    else payload
                )
                for row in rows:
                    if not isinstance(row, list) or len(row) < 5:
                        continue
                    stamp, original, status, mime, digest = (
                        str(value or "") for value in row[:5]
                    )
                    parsed_original = urllib.parse.urlsplit(original)
                    host = (parsed_original.hostname or "").lower().rstrip(".")
                    if host not in {domain, f"www.{domain}"}:
                        continue
                    if parsed_original.path not in {"", "/"} or status != "200":
                        continue
                    if mime and not mime.lower().startswith("text/html"):
                        continue
                    try:
                        at = datetime.strptime(stamp[:14], "%Y%m%d%H%M%S").replace(
                            tzinfo=timezone.utc
                        )
                    except ValueError:
                        continue
                    if at > datetime.now(timezone.utc) + timedelta(days=1):
                        continue
                    captures.append(
                        {
                            "timestamp": stamp[:14],
                            "captured_at": at.isoformat(),
                            "original_url": f"https://{host}/",
                            "status": status,
                            "mime": mime,
                            "digest": digest,
                            "snapshot_url": (
                                f"https://web.archive.org/web/{stamp[:14]}/"
                                f"https://{host}/"
                            ),
                        }
                    )
                captures.sort(key=lambda item: item["timestamp"])
                unique: list[dict[str, Any]] = []
                seen: set[tuple[str, str]] = set()
                for capture in captures:
                    key = (capture["timestamp"], capture["digest"])
                    if key not in seen:
                        seen.add(key)
                        unique.append(capture)
                captures = unique
                cdx_ok = True
            except (IndexError, TypeError, ValueError) as exc:
                errors.append(f"cdx: {exc}")
                result["_cdx_api_error"] = str(exc)
        else:
            message = f"cdx: HTTP {response_status(cdx)}"
            errors.append(message)
            result["_cdx_api_error"] = message

        if captures:
            result["sample_history"] = [c["timestamp"] for c in captures[:10]]
            result["first_snapshot"] = captures[0]["captured_at"]
            result["last_snapshot"] = captures[-1]["captured_at"]
            result["archive_history"] = {
                "captures_sampled": len(captures),
                "sample_truncated": len(captures) >= 1000,
                "first_capture_at": captures[0]["captured_at"],
                "last_capture_at": captures[-1]["captured_at"],
                "distinct_digests": len(
                    {c["digest"] for c in captures if c["digest"]}
                ),
                "captures": captures[:50],
                "captures_truncated": len(captures) > 50,
                "note": (
                    "Campione CDX homepage 200/text-html con collapse per "
                    "digest: versioni distinte campionate, non totale "
                    "assoluto delle catture."
                ),
            }
            if not result["latest_snapshot"]:
                last = captures[-1]
                result["latest_snapshot"] = {
                    "available": True,
                    "url": last["snapshot_url"],
                    "timestamp": last["timestamp"],
                    "status": "200",
                    "original_url": last["original_url"],
                }
        result["has_any_snapshot"] = bool(result["latest_snapshot"]) or bool(captures)
        result["coverage"] = (
            "complete" if available_ok and cdx_ok
            else "partial" if available_ok or cdx_ok
            else "unavailable"
        )
        if not result["has_any_snapshot"] and result["coverage"] == "complete":
            result["_note"] = (
                "nessuno snapshot homepage 200/text-html trovato: "
                "probabilmente mai archiviata da Archive.org"
            )
        if errors:
            result["_errors"] = errors
            if result["coverage"] == "partial":
                return degraded_result(
                    source_id,
                    "Wayback copertura parziale: " + "; ".join(errors),
                    data=result,
                )
            return error_result(source_id, "; ".join(errors), data=result)
        return ok_result(source_id, result)

    def reverse_ip(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        """Domini co-ospitati: stessa API di hackertarget_reverse_ip.

        Delega al client HackerTarget condiviso (cache+lock per
        istanza): se la sezione hackertarget ha gia' chiamato
        reverseiplookup per questo IP — anche in parallelo — qui si
        riusa quel risultato dichiarato, senza seconda chiamata e
        senza consumare di nuovo la quota gratuita. La forma dei
        dati resta quella storica (``co_hosted_domains``).
        """
        source_id = "reverse_ip"
        if not ip:
            return error_result(
                source_id, "nessun IP disponibile", data={"co_hosted_domains": [], "count": 0}
            )
        result = self._hackertarget_source().reverse_ip(ip)
        reused = bool(result.metadata.get("riusato"))
        if result.status.status != "ok" or not isinstance(result.data, dict):
            data: dict[str, Any] = {"co_hosted_domains": [], "count": 0, "ip": ip}
            if isinstance(result.data, dict):
                data.update(
                    {k: v for k, v in result.data.items() if k not in data}
                )
            if reused:
                data["_riuso"] = (
                    "errore HackerTarget riusato dalla stessa chiamata "
                    "gia' fatta in questa scansione: nessuna seconda "
                    "chiamata, quota non consumata di nuovo"
                )
            return error_result(
                source_id,
                result.status.error or "errore HackerTarget (reverse IP)",
                data=data,
                metadata=dict(result.metadata),
            )
        domains = list(result.data.get("domains") or [])
        data = {
            "co_hosted_domains": domains,
            "count": int(result.data.get("count") or len(domains)),
            "ip": ip,
            "_source": result.data.get("_source"),
        }
        if len(domains) > 15:
            data["_note"] = (
                f"{len(domains)} domini sullo stesso IP: numero tipico di hosting condiviso (shared hosting). La sola co-locazione IP NON indica un collegamento reale con questi domini - va incrociata con altri segnali (registrant, nameserver, pattern di contenuto) prima di considerarla significativa."
            )
        elif domains:
            data["_note"] = (
                f"Solo {len(domains)} domini sullo stesso IP: numero basso, potenzialmente più significativo di un hosting condiviso di massa - vale la pena verificare se condividono altri segnali (registrant, nameserver, tema)."
            )
        if reused:
            data["_riuso"] = (
                "risultato riusato dalla stessa chiamata HackerTarget "
                "gia' fatta in questa scansione (reverse_ip/hackertarget "
                "condividono l'API): nessuna seconda chiamata, quota "
                "gratuita non consumata di nuovo"
            )
        return ok_result(source_id, data, metadata=dict(result.metadata))

    def reverse_dns(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        source_id = "reverse_dns"
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        try:
            hostname, aliases, _ = socket.gethostbyaddr(ip)
            return ok_result(source_id, {"ptr_hostname": hostname, "aliases": aliases})
        except socket.herror as exc:
            return error_result(source_id, f"nessun record PTR trovato: {exc}")
        except OSError as exc:
            return error_result(source_id, str(exc))

    def ip_info(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        source_id = "ip_info"
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        response = get_response(
            self.http,
            f"http://ip-api.com/json/{ip}",
            headers=_headers(self.config),
            params={"fields": "status,country,regionName,city,isp,org,as,query"},
        )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            data = parse_json(response)
            if not isinstance(data, dict):
                raise ValueError("ip-api payload non è un oggetto")
            data["resolved_ip"] = ip
            return ok_result(source_id, data, raw=data)
        except (TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def reputation(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        source_id = "abuseipdb"
        if not self.config.abuseipdb_api_key:
            return skipped_result(source_id, "ABUSEIPDB_API_KEY non configurata")
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        response = get_response(
            self.http,
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key": self.config.abuseipdb_api_key,
                "Accept": "application/json",
                **_headers(self.config),
            },
            params={"ipAddress": ip, "maxAgeInDays": 90},
        )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            data = payload.get("data", {})
            return ok_result(
                source_id,
                {
                    "abuse_confidence_score": data.get("abuseConfidenceScore"),
                    "total_reports": data.get("totalReports"),
                    "is_whitelisted": data.get("isWhitelisted"),
                    "isp": data.get("isp"),
                    "country": data.get("countryCode"),
                    "last_reported_at": data.get("lastReportedAt"),
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def shodan_internetdb(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        source_id = "shodan_internetdb"
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        response = get_response(
            self.http,
            f"https://internetdb.shodan.io/{ip}",
            headers=_headers(self.config),
        )
        if response_status(response) == 404:
            return ok_result(
                source_id,
                {"found": False, "_note": "Shodan non ha dati recenti per questo IP"},
            )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            data = {
                "found": True,
                "open_ports": payload.get("ports", []),
                "hostnames": payload.get("hostnames", []),
                "cpes": payload.get("cpes", []),
                "known_vulnerabilities": payload.get("vulns", []),
                "tags": payload.get("tags", []),
                "_source": "internetdb.shodan.io (dati passivi, nessuna scansione attiva effettuata da noi)",
            }
            return ok_result(source_id, data, raw=payload)
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def tls(self, domain: str) -> SourceResult[dict[str, Any]]:
        key = "tls:" + (domain or "").strip().lower()
        with self._singleflight(key):
            return self._tls_impl(domain)

    def _tls_impl(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Certificato TLS: retry prudente e errori specifici in italiano.

        Un solo retry (timeout ridotto) solo su timeout; il probe di
        default prova gia' l'altra famiglia IP (IPv4/IPv6). Certificato
        non valido/rifiuto: nessun retry cieco. In errore la sezione
        resta con dominio e ``certificate: None`` dichiarato — nessun
        campo del certificato viene inventato. L'esito viene riusato
        se lo scanner riprova la fonte: niente seconda attesa lunga.
        """
        domain = (domain or "").strip().lower()
        if not domain:
            return error_result(
                "tls", "dominio non valido per il controllo TLS",
                data={"domain": domain, "certificate": None},
            )
        with self._slow_lock:
            cached = self._tls_cache.get(domain)
        if cached is not None:
            data = copy.deepcopy(cached.data) if isinstance(cached.data, dict) else cached.data
            if isinstance(data, dict):
                data["_riuso"] = (
                    "esito TLS riusato dalla stessa scansione: nessuna "
                    "seconda attesa/handshake"
                )
            if cached.status.status == "ok":
                return ok_result("tls", data, metadata={"riusato": True})
            return error_result(
                "tls", cached.status.error or "errore TLS",
                data=data, metadata={"riusato": True},
            )
        attempts = 0
        last_exc: Exception | None = None
        for attempt in range(2):
            attempts += 1
            timeout = (
                self.config.http_timeout
                if attempt == 0
                else max(2.0, min(self.config.http_timeout, 5.0))
            )
            try:
                result = ok_result(
                    "tls", dict(self.tls_probe(domain, timeout))
                )
                with self._slow_lock:
                    self._tls_cache[domain] = result
                    while len(self._tls_cache) > 256:
                        self._tls_cache.pop(next(iter(self._tls_cache)), None)
                return result
            except Exception as exc:  # probe iniettabile: mai traceback
                last_exc = exc
                if attempt == 0 and _is_tls_timeout(exc):
                    continue
                break
        exc = last_exc or OSError("errore TLS sconosciuto")
        text = str(exc)
        lowered = text.lower()
        if _is_tls_timeout(exc):
            message = (
                f"timeout TLS per {domain} dopo {attempts} "
                f"{'tentativo' if attempts == 1 else 'tentativi'} "
                "(fallback IPv4/IPv6 incluso nel probe di default): "
                "handshake non completato, certificato non ottenuto e "
                "nessun dato inventato; riprova con rete stabile"
            )
        elif isinstance(exc, ssl.SSLCertVerificationError) or (
            "certificate" in lowered and ("verify" in lowered or "expired" in lowered or "self-signed" in lowered or "self signed" in lowered)
        ):
            message = (
                f"certificato TLS di {domain} non verificabile "
                f"({text}): issuer/scadenza non dichiarati perche' la "
                "verifica e' fallita, nessun dato inventato"
            )
        elif isinstance(exc, ssl.SSLError):
            message = (
                f"errore TLS per {domain} ({text}): handshake fallito, "
                "certificato non ottenuto e nessun dato inventato"
            )
        elif "non consentita" in lowered or "non verificabile" in lowered:
            message = (
                f"TLS non eseguito per {domain}: {text} (destinazione "
                "non pubblica/verificabile in questo ambiente, "
                "certificato non ottenuto)"
            )
        elif isinstance(exc, ConnectionRefusedError) or "refused" in lowered or "rifiutata" in lowered:
            message = (
                f"connessione TLS rifiutata da {domain} sulla porta 443 "
                f"({text}): certificato non ottenuto"
            )
        elif isinstance(exc, socket.gaierror):
            message = (
                f"nome {domain} non risolvibile per il controllo TLS "
                f"({text}): certificato non ottenuto"
            )
        else:
            message = (
                f"controllo TLS fallito per {domain} ({text}): "
                "certificato non ottenuto e nessun dato inventato"
            )
        result = error_result(
            "tls",
            message,
            data={
                "domain": domain,
                "certificate": None,
                "tentativi": attempts,
                "_note": "sezione TLS presente ma senza certificato: errore dichiarato, nessun campo inventato",
            },
            metadata={"tentativi": attempts},
        )
        with self._slow_lock:
            self._tls_cache[domain] = result
            while len(self._tls_cache) > 256:
                self._tls_cache.pop(next(iter(self._tls_cache)), None)
        return result

    def nvd_by_cpe(
        self, cpe: str, max_results: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        return self._nvd_query("cpeName", cpe, max_results, "cpe")

    def nvd_by_keyword(
        self, keyword: str, max_results: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        return self._nvd_query("keywordSearch", keyword, max_results, "keyword")

    def _nvd_query(
        self, parameter: str, value: str, max_results: int | None, key: str
    ) -> SourceResult[dict[str, Any]]:
        source_id = "nvd"
        response = get_response(
            self.http,
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            headers=_headers(self.config),
            params={
                parameter: _cpe23(value) if parameter == "cpeName" else value,
                "resultsPerPage": max_results or self.config.nvd_max_results,
            },
        )
        if parameter == "cpeName" and response_status(response) == 404:
            return ok_result(
                source_id,
                {
                    key: value,
                    "cve_count": 0,
                    "cves": [],
                    "_note": "NVD non riconosce questo CPE (404): nessun CVE associato, non è un errore del sito",
                },
            )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            cves: list[dict[str, Any]] = []
            for item in payload.get("vulnerabilities", []):
                cve = item.get("cve", {})
                metrics = cve.get("metrics", {})
                severity = None
                for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if metric_key in metrics and metrics[metric_key]:
                        metric = metrics[metric_key][0]
                        severity = metric.get("cvssData", {}).get(
                            "baseSeverity"
                        ) or metric.get("baseSeverity")
                        break
                descriptions = cve.get("descriptions", [])
                description = next(
                    (d.get("value") for d in descriptions if d.get("lang") == "en"), ""
                )
                item_data: dict[str, Any] = {
                    "id": cve.get("id"),
                    "published": cve.get("published"),
                    "description": str(description)[:300],
                }
                if key == "cpe":
                    item_data["severity"] = severity
                cves.append(item_data)
            data = {key: value, "cve_count": len(cves), "cves": cves}
            return ok_result(source_id, data, raw=payload)
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc), data={key: value})

    def known_vulnerabilities(
        self, http_fingerprint: Mapping[str, Any], shodan_data: Mapping[str, Any]
    ) -> SourceResult[dict[str, Any]]:
        signals = extract_software_signals(http_fingerprint, shodan_data)
        if not signals:
            return ok_result(
                "nvd",
                {
                    "_note": "nessuna stringa software/versione identificabile da header o Shodan per la ricerca CVE"
                },
            )
        results: list[dict[str, Any]] = []
        for index, (kind, value) in enumerate(signals):
            if index and self.config.nvd_delay:
                time.sleep(self.config.nvd_delay)
            if kind == "cpe":
                result = self.nvd_by_cpe(value)
            else:
                result = self.nvd_by_keyword(value)
            if result.data is not None:
                results.append(result.data)
            if result.status.status == "error":
                return error_result(
                    "nvd",
                    result.status.error or "NVD errore",
                    data={"details": results},
                )
        total = sum(int(item.get("cve_count", 0)) for item in results)
        return ok_result(
            "nvd",
            {
                "signals_checked": [value for _, value in signals],
                "total_cves_found": total,
                "details": results,
                "_note": "Fonte: NVD (nvd.nist.gov, database pubblico NIST). Un CVE trovato per la versione software NON conferma che il sito sia effettivamente vulnerabile/non patchato - richiede verifica manuale.",
            },
        )

    # ------------------------------------------------------------------
    # Legacy-parity sources (G1): zone transfer, SPF, scan engines, HTTP
    # fingerprint, robots/sitemap and typosquat permutations.
    # ------------------------------------------------------------------

    def zone_transfer(self, domain: str) -> SourceResult[dict[str, Any]]:
        source_id = "dns_zone_transfer"
        labels = domain.strip(".").split(".")
        nameservers: list[str] = []
        last_exc: Exception | None = None
        zone = domain
        for i in range(0, max(1, len(labels) - 1)):
            zone = ".".join(labels[i:])
            try:
                nameservers = [
                    str(ns).rstrip(".")
                    for ns in self.dns_resolver(zone, "NS", self.config.dns_timeout)
                ]
            except Exception as exc:
                last_exc = exc
                nameservers = []
            if nameservers:
                break
        if not nameservers:
            if last_exc is not None and "answer" not in str(last_exc).lower() and "NXDOMAIN" not in str(last_exc) and "does not exist" not in str(last_exc).lower():
                return error_result(
                    source_id, f"impossibile risolvere i nameserver: {last_exc}"
                )
            return skipped_result(
                source_id,
                "nessun record NS trovato per il nome o per i domini superiori: "
                "trasferimento di zona non applicabile",
            )
        domain = zone
        results: dict[str, Any] = {}
        any_vulnerable = False
        for nameserver in nameservers[:5]:
            try:
                records = list(self.zone_transfer_probe(nameserver, domain, 10.0))
                results[nameserver] = {
                    "vulnerable": True,
                    "records_exposed": len(records),
                    "sample_records": records[:20],
                }
                any_vulnerable = True
            except Exception:
                results[nameserver] = {
                    "vulnerable": False,
                    "note": "trasferimento di zona negato (comportamento corretto)",
                }
        note = (
            "ATTENZIONE: il DNS espone l'intera lista di sottodomini/record tramite "
            "trasferimento di zona - misconfigurazione seria, oggi rara, da segnalare."
            if any_vulnerable
            else "Nessun nameserver vulnerabile - comportamento corretto/atteso per la stragrande maggioranza dei domini oggi."
        )
        return ok_result(
            source_id,
            {
                "nameservers_checked": nameservers,
                "results": results,
                "any_vulnerable": any_vulnerable,
                "_note": note,
            },
        )

    def spf_analysis(
        self, txt_records: Sequence[str], already_checked_ip: str | None = None
    ) -> SourceResult[dict[str, Any]]:
        source_id = "spf_analysis"
        spf = extract_spf_ips(txt_records)
        analysis: dict[str, Any] = {}
        for entry in spf["ips"]:
            ip = entry.split("/")[0]
            if ip == already_checked_ip:
                analysis[ip] = {
                    "_note": "coincide con l'IP principale del dominio, già analizzato altrove"
                }
                continue
            analysis[ip] = {
                "ip_info": self.ip_info(ip).to_dict(),
                "reverse_dns": self.reverse_dns(ip).to_dict(),
                "abuseipdb": self.reputation(ip).to_dict(),
            }
        return ok_result(
            source_id,
            {
                "spf_ips_found": spf["ips"],
                "spf_includes": spf["includes"],
                "additional_ips_analysis": analysis,
            },
        )

    def email_auth(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Postura SPF/DMARC/MTA-STS/TLS-RPT/CAA/BIMI da DNS pubblico."""
        from .email_auth import email_auth_posture
        data = email_auth_posture(domain, self.dns_resolver, self.config.dns_timeout)
        if data["coverage_errors"] and not data["mx"] and not data["spf"]["present"] and not data["dmarc"]["present"]:
            return error_result("email_auth", "; ".join(data["coverage_errors"][:3]), data=data)
        return ok_result("email_auth", data)

    def censys(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        source_id = "censys"
        token = self.config.censys_api_token
        if not token:
            return skipped_result(
                source_id,
                "CENSYS_API_TOKEN non impostata (registrazione gratuita su accounts.censys.io/register)",
            )
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        response = get_response(
            self.http,
            f"https://search.censys.io/api/v2/hosts/{ip}",
            headers=_headers(self.config, {"Authorization": f"Bearer {token}"}),
        )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            result = payload.get("result", {})
            services = result.get("services", [])
            return ok_result(
                source_id,
                {
                    "found": True,
                    "open_ports": [s.get("port") for s in services],
                    "services": [
                        {"port": s.get("port"), "protocol": s.get("service_name")}
                        for s in services
                    ],
                    "location": result.get("location", {}).get("country"),
                    "autonomous_system": result.get("autonomous_system", {}).get(
                        "name"
                    ),
                    "_source": "search.censys.io (dati passivi)",
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def netlas(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        source_id = "netlas"
        key = self.config.netlas_api_key
        if not key:
            return skipped_result(
                source_id,
                "NETLAS_API_KEY non impostata (registrazione gratuita su "
                "app.netlas.io, piano Community: 50 richieste/giorno)",
            )
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        response = self.http.get(
            f"https://app.netlas.io/api/host/{ip}/",
            headers=_headers(
                self.config, {"Authorization": f"Bearer {key}"}
            ),
        )
        status = response_status(response)
        if status == 404:
            return ok_result(
                source_id,
                {
                    "found": False,
                    "_note": "Netlas non ha informazioni su questo IP (404), non e' un errore",
                    "_source": "app.netlas.io (dati passivi)",
                },
            )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            if status in (401, 403):
                return error_result(
                    source_id,
                    failure.status.error
                    + " | chiave non valida o piano senza accesso a questa API "
                    "(controlla con: osintr --check-keys)",
                )
            return failure
        try:
            payload = parse_json(response)
            ports = payload.get("ports") or []
            return ok_result(
                source_id,
                {
                    "found": bool(ports or payload.get("organization")),
                    "organization": payload.get("organization"),
                    "ports_services": [
                        {"port": p.get("port"), "service": p.get("protocol")}
                        for p in ports[:20]
                        if isinstance(p, dict)
                    ],
                    "domains_count": payload.get("domains_count"),
                    "privacy": payload.get("privacy"),
                    "_source": "app.netlas.io (dati passivi)",
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def virustotal(self, target: str) -> SourceResult[dict[str, Any]]:
        """VirusTotal API v3 (richiede VIRUSTOTAL_API_KEY, gratis): verdetto 70+ motori."""
        return VirusTotalSource(
            self.http, VirusTotalConfig(api_key=self.config.virustotal_api_key)
        ).lookup(target)

    def otx(self, target: str) -> SourceResult[dict[str, Any]]:
        """AlienVault OTX (richiede OTX_API_KEY, gratis): IOC, DNS passivo, pulse."""
        return OTXSource(self.http, OTXConfig(api_key=self.config.otx_api_key)).lookup(
            target
        )

    def urlscan_search(self, domain: str) -> SourceResult[dict[str, Any]]:
        """urlscan.io: ricerca keyless di scansioni esistenti del dominio."""
        return UrlscanSources(
            self.http, UrlscanConfig(api_key=self.config.urlscan_api_key)
        ).search(domain)

    def abusech(self, target: str) -> SourceResult[dict[str, Any]]:
        """abuse.ch (URLhaus + ThreatFox + MalwareBazaar, richiede ABUSECH_API_KEY)."""
        return AbuseChSource(
            self.http, AbuseChConfig(api_key=self.config.abusech_api_key)
        ).lookup(target)

    def securitytrails(self, domain: str) -> SourceResult[dict[str, Any]]:
        """SecurityTrails (sottodomini + storia DNS, richiede SECURITYTRAILS_API_KEY)."""
        return SecurityTrailsSource(
            self.http,
            SecurityTrailsConfig(api_key=self.config.securitytrails_api_key),
        ).lookup(domain)

    def crtsh_org(self, name: str) -> SourceResult[dict[str, Any]]:
        """crt.sh: certificati per nome di organizzazione (senza chiave)."""
        return CrtShSource(self.http, CrtShConfig()).organization_search(name)

    def bscscan(self, address: str) -> SourceResult[dict[str, Any]]:
        """BscScan via Etherscan V2 (saldo BNB + token BEP-20, chainid=56, chiave ETHERSCAN_API_KEY)."""
        return BscScanSource(
            self.http, BscScanConfig(api_key=self.config.etherscan_api_key)
        ).account(address)

    def tronscan(self, address: str) -> SourceResult[dict[str, Any]]:
        """Tronscan (saldo TRX + token TRC-20, richiede TRONSCAN_API_KEY)."""
        return TronScanSource(
            self.http, TronScanConfig(api_key=self.config.tronscan_api_key)
        ).account(address)

    def mapillary(self, latitude: float, longitude: float, radius_m: float = 500.0) -> SourceResult[dict[str, Any]]:
        """Mapillary (foto a livello strada, richiede MAPILLARY_API_KEY)."""
        return MapillarySource(
            self.http, MapillaryConfig(api_key=self.config.mapillary_api_key)
        ).images(latitude, longitude, radius_m)

    def bitcoin(self, address: str) -> SourceResult[dict[str, Any]]:
        """mempool.space (saldo + transazioni BTC, senza chiave)."""
        return BitcoinSource(self.http, BitcoinConfig()).address(address)

    def gleif(self, name: str) -> SourceResult[dict[str, Any]]:
        """GLEIF LEI (entita' legali per nome, senza chiave)."""
        return GleifSource(self.http, GleifConfig()).search(name)

    def icij(self, name: str) -> SourceResult[dict[str, Any]]:
        """ICIJ Offshore Leaks (Panama/Pandora Papers, senza chiave)."""
        return IcijSource(self.http, IcijConfig()).search(name)

    def ripestat(self, resource: str) -> SourceResult[dict[str, Any]]:
        """RIPEstat (ASN/prefisso/contatto abuse per IP, senza chiave)."""
        return RipeStatSource(self.http, RipeStatConfig()).lookup(resource)

    def hackertarget_reverse_ip(self, ip: str) -> SourceResult[dict[str, Any]]:
        """HackerTarget reverse IP (stessa chiamata/cache di reverse_ip)."""
        return self._hackertarget_source().reverse_ip(ip)

    def hackertarget_host_search(
        self, domain: str
    ) -> SourceResult[dict[str, Any]]:
        """HackerTarget host search (hostname noti di un dominio, gratis)."""
        return self._hackertarget_source().host_search(domain)

    def leakcheck(self, email: str) -> SourceResult[dict[str, Any]]:
        """LeakCheck public (fonti breach e campi esposti, senza chiave)."""
        return LeakCheckSource(self.http, LeakCheckConfig()).lookup(email)

    def hudsonrock_email(self, email: str) -> SourceResult[dict[str, Any]]:
        """Hudson Rock (email nei log infostealer, senza chiave)."""
        return HudsonRockSource(self.http, HudsonRockConfig()).email(email)

    def hudsonrock_username(
        self, username: str
    ) -> SourceResult[dict[str, Any]]:
        """Hudson Rock (username nei log infostealer, senza chiave)."""
        return HudsonRockSource(self.http, HudsonRockConfig()).username(
            username
        )

    def hudsonrock_domain(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Hudson Rock (dipendenti/utenti infetti di un dominio)."""
        return HudsonRockSource(self.http, HudsonRockConfig()).domain(domain)

    def hunter(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Hunter.io (email pubbliche di un dominio, chiave gratuita)."""
        return HunterSource(
            self.http, HunterConfig(api_key=self.config.hunter_api_key)
        ).domain_search(domain)

    def arcticshift(self, username: str) -> SourceResult[dict[str, Any]]:
        """Arctic Shift (archivio Reddit per username, senza chiave)."""
        return ArcticShiftSource(self.http, ArcticShiftConfig()).lookup(
            username
        )

    def opensky_icao24(self, icao24: str) -> SourceResult[dict[str, Any]]:
        """OpenSky (volo ADS-B pubblico per ICAO24, senza chiave)."""
        return OpenSkySource(self.http, OpenSkyConfig()).by_icao24(icao24)

    def ais_mmsi(self, mmsi: str) -> SourceResult[dict[str, Any]]:
        """Open Waters AIS (nave per MMSI, senza chiave)."""
        return AisSource(self.http, AisConfig()).by_mmsi(mmsi)

    def opencellid(
        self, mcc: int, mnc: int, lac: int, cellid: int
    ) -> SourceResult[dict[str, Any]]:
        """OpenCelliD (cella MCC/MNC/LAC/CID, chiave gratuita)."""
        return OpenCellIdSource(
            self.http,
            OpenCellIdConfig(api_key=self.config.opencellid_api_key),
        ).cell(mcc, mnc, lac, cellid)

    def kev_check(self, cves: Any) -> SourceResult[dict[str, Any]]:
        """CISA KEV + EPSS per una lista di CVE (senza chiave)."""
        return KevEpssSource(self.http, KevEpssConfig()).check(cves)

    def edgar(self, name: str) -> SourceResult[dict[str, Any]]:
        """SEC EDGAR (societa' quotate USA per nome, senza chiave)."""
        return EdgarSource(self.http, EdgarConfig()).search(name)

    def regulators(self, query: str) -> SourceResult[dict[str, Any]]:
        """Registri ESMA MiCA (CASP autorizzati + non conformi/CONSOB)."""
        return RegulatorsSource(self.http, RegulatorsConfig()).search(query)

    def portugal_nif(self, nif: str) -> SourceResult[dict[str, Any]]:
        """Societa' portoghese per NIF (eInforma, senza chiave)."""
        return PortugalRegistrySource(
            self.http, PortugalRegistryConfig()
        ).by_nif(nif)

    def statistics(self, geo: str) -> SourceResult[dict[str, Any]]:
        """Eurostat (indicatori di contesto per paese/regione)."""
        return StatisticsSource(self.http, StatisticsConfig()).eurostat(geo)

    def greynoise(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        with self._singleflight("greynoise:" + str(ip or "")):
            return self._greynoise_impl(ip)

    def _greynoise_impl(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        """GreyNoise Community: 429/no-key specifici, sezione mai persa.

        Senza chiave l'endpoint anonimo consente 10 ricerche/giorno;
        con GREYNOISE_API_KEY gratuita 50/settimana. Un 429 non si
        riprova (consumerebbe quota/tempo) e il messaggio distingue
        quota anonima da quota con chiave. Solo errori transitori
        (rete/5xx) hanno un retry prudente. L'esito e' riusato nella
        stessa scansione se lo scanner riprova la fonte.
        """
        if not ip:
            return error_result(
                "greynoise", "nessun IP disponibile",
                data={"ip": None, "classification": None},
            )
        with self._slow_lock:
            cached = self._greynoise_cache.get(ip)
        if cached is not None:
            data = copy.deepcopy(cached.data) if isinstance(cached.data, dict) else cached.data
            if isinstance(data, dict):
                data["_riuso"] = (
                    "esito GreyNoise riusato dalla stessa scansione: "
                    "nessuna seconda chiamata, quota non consumata di nuovo"
                )
            if cached.status.status == "ok":
                return ok_result("greynoise", data, metadata={"riusato": True})
            return error_result(
                "greynoise", cached.status.error or "errore GreyNoise",
                data=data, metadata={"riusato": True},
            )
        has_key = bool((self.config.greynoise_api_key or "").strip())
        result = greynoise_check(
            ip, self.http, api_key=self.config.greynoise_api_key
        )
        retry_note = ""
        if not result.ok:
            message = result.error or "errore GreyNoise"
            lowered = message.lower()
            transient = (
                "non è raggiungibile" in lowered
                or "non e' raggiungibile" in lowered
                or "temporaneo" in lowered
                or any(f"({code})" in message for code in (500, 502, 503, 504))
            )
            if transient:
                # Un solo retry prudente; 429/401/403 mai (quota/chiave).
                result = greynoise_check(
                    ip, self.http, api_key=self.config.greynoise_api_key
                )
                if not result.ok:
                    retry_note = (
                        " (dopo un retry prudente su errore transitorio)"
                    )
        if result.ok:
            data = result.to_dict()
            if not has_key:
                data["_note"] = (
                    "GreyNoise senza chiave (quota anonima Community: "
                    "10 ricerche/giorno); con GREYNOISE_API_KEY gratuita "
                    "la quota sale a 50 ricerche/settimana"
                )
            out = ok_result("greynoise", data)
        else:
            message = (result.error or "errore GreyNoise") + retry_note
            # Messaggi specifici quota/chiave (il testo base viene da
            # greynoise_check; qui si dichiara lo stato della chiave).
            if "429" in message or "limite di richieste" in message.lower():
                if has_key:
                    message = (
                        "Quota GreyNoise esaurita (429) nonostante la "
                        "chiave configurata (Community con account: 50 "
                        "ricerche/settimana): riprova piu' tardi, nessun "
                        "retry immediato per non consumare altra quota"
                    )
                else:
                    message = (
                        "Quota anonima GreyNoise esaurita (429) e nessuna "
                        "chiave configurata: senza GREYNOISE_API_KEY il "
                        "limite e' 10 ricerche/giorno; inserisci la "
                        "chiave gratuita con «osintr --setup» (50 "
                        "ricerche/settimana) oppure riprova domani; "
                        "nessun retry immediato"
                    )
            elif ("401" in message or "403" in message) and not has_key:
                message = (
                    "GreyNoise richiede una chiave per questa richiesta "
                    f"({message}) e nessuna GREYNOISE_API_KEY e' "
                    "configurata: inseriscila con «osintr --setup»"
                )
            data = result.to_dict()
            data["chiave_configurata"] = has_key
            data["_note"] = (
                "sezione GreyNoise presente ma senza classificazione: "
                "errore dichiarato, nessun esito inventato"
            )
            out = error_result("greynoise", message, data=data)
        with self._slow_lock:
            self._greynoise_cache[ip] = out
            while len(self._greynoise_cache) > 256:
                self._greynoise_cache.pop(
                    next(iter(self._greynoise_cache)), None
                )
        return out

    def favicon(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Hash favicon (MurmurHash3, stile Shodan) per correlare domini gemelli."""
        source_id = "favicon"
        if not domain or not isinstance(domain, str):
            return error_result(source_id, "dominio non valido")
        response = get_response(
            self.http,
            f"https://{domain.strip()}/favicon.ico",
            headers=_headers(self.config),
        )
        if response_status(response) == 0 and not domain.strip().startswith("www."):
            response = get_response(self.http, f"https://www.{domain.strip()}/favicon.ico", headers=_headers(self.config))
        status = response_status(response)
        if status == 404:
            return ok_result(
                source_id,
                {
                    "found": False,
                    "_note": "nessuna favicon su questo dominio (404), non è un errore",
                },
            )
        if status == 0 or not 200 <= status < 300:
            failure = _source_http_error(source_id, response)
            return failure if failure is not None else error_result(
                source_id, "favicon non raggiungibile"
            )
        body = response.body or b""
        if not body:
            return ok_result(
                source_id,
                {"found": False, "_note": "favicon vuota, nessun hash calcolabile"},
            )
        try:
            return ok_result(
                source_id,
                {
                    "found": True,
                    "favicon_hash": favicon_hash(body),
                    "_note": "indicatore debole: favicon di default, CDN o template comuni possono dare lo stesso hash",
                },
            )
        except ValueError as exc:
            return error_result(source_id, str(exc))

    def shodan(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        """Shodan Host API (richiede SHODAN_API_KEY): porte, servizi, CVE noti, hostname."""
        source_id = "shodan"
        key = self.config.shodan_api_key
        if not key:
            return skipped_result(
                source_id,
                "SHODAN_API_KEY non impostata (account su account.shodan.io)",
            )
        if not ip:
            return error_result(source_id, "nessun IP disponibile")
        response = get_response(
            self.http,
            f"https://api.shodan.io/shodan/host/{ip}",
            headers=_headers(self.config),
            params={"key": key, "minify": "false"},
        )
        status = response_status(response)
        if status == 404:
            return ok_result(
                source_id,
                {
                    "found": False,
                    "_note": "Shodan non ha informazioni su questo IP (404), non e' un errore",
                    "_source": "api.shodan.io (dati passivi)",
                },
            )
        if status == 403:
            return skipped_result(
                source_id,
                "Shodan 403: la chiave e' stata letta ma l'account non include la "
                "ricerca per IP (serve il piano Membership o superiore); si usa "
                "InternetDB, gratuito. " + service_message(response),
            )
        if status == 401:
            return error_result(
                source_id, "Shodan 401: chiave non valida. " + service_message(response)
            )
        failure = _source_http_error(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            services = payload.get("data") or []
            vulns = payload.get("vulns") or []
            if isinstance(vulns, dict):
                vulns = list(vulns)
            return ok_result(
                source_id,
                {
                    "found": True,
                    "open_ports": sorted(payload.get("ports") or []),
                    "hostnames": payload.get("hostnames") or [],
                    "organization": payload.get("org"),
                    "isp": payload.get("isp"),
                    "country": payload.get("country_name"),
                    "os": payload.get("os"),
                    "tags": payload.get("tags") or [],
                    "known_vulnerabilities": sorted(vulns)[:50],
                    "services": [
                        {
                            "port": s.get("port"),
                            "transport": s.get("transport"),
                            "product": s.get("product"),
                            "version": s.get("version"),
                        }
                        for s in services[:30]
                        if isinstance(s, dict)
                    ],
                    "last_update": payload.get("last_update"),
                    "_source": "api.shodan.io (dati passivi, nessuna scansione attiva da parte nostra)",
                },
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def additional_scan_engines(self, ip: str | None) -> SourceResult[dict[str, Any]]:
        parts = {
            "censys": self.censys(ip),
            "netlas": self.netlas(ip),
            "shodan": self.shodan(ip),
        }
        data = {
            name: part.data
            if part.data is not None
            else {part.status.status: part.status.error or part.status.reason}
            for name, part in parts.items()
        }
        errors = [
            f"{name}: {part.status.error}"
            for name, part in parts.items()
            if part.status.status == "error"
        ]
        if errors:
            return error_result("additional_scan_engines", "; ".join(errors), data=data)
        return ok_result("additional_scan_engines", data)

    def http_fingerprint(
        self, domain: str, retries: int = 0, retry_delay: float = 0.0
    ) -> SourceResult[dict[str, Any]]:
        source_id = "http_fingerprint"
        result: dict[str, Any] = {"attempts": []}
        hosts = [domain] if domain.startswith("www.") else [domain, f"www.{domain}"]
        candidates = [f"https://{hosts[0]}"] + ([f"https://{hosts[1]}"] if len(hosts) > 1 else []) + [f"http://{hosts[0]}"]
        for candidate in candidates:
            scheme = candidate.split(":", 1)[0]
            last_error = ""
            for attempt in range(retries + 1):
                result["attempts"].append(candidate)
                response = get_response(
                    self.http,
                    candidate,
                    headers=_headers(self.config),
                )
                status = response_status(response)
                if status == 0:
                    last_error = (
                        getattr(response, "error", "") or "richiesta HTTP bloccata"
                    )
                    if attempt < retries:
                        if retry_delay:
                            time.sleep(retry_delay)
                        continue
                    break
                text = response_text(response)
                headers = dict(getattr(response, "headers", {}) or {})
                lowered = {str(k).lower(): v for k, v in headers.items()}
                cookies = list(getattr(response, "set_cookies", ()) or ())
                # Contatti dagli attributi HTML (mailto:/tel:/href) con
                # beautifulsoup4 se presente, fallback stdlib: uniscono
                # (non sostituiscono) l'estrazione storica da testo.
                from ..optional_libs import extract_html_contacts

                html_contacts = extract_html_contacts(text, candidate + "/")
                social_links = extract_social_media_links(text)
                for platform, handles in extract_social_media_links(
                    " ".join(html_contacts["links"])
                ).items():
                    merged = sorted(set(social_links.get(platform, [])) | set(handles))
                    social_links[platform] = merged[:3]
                result.update(
                    {
                        "final_url": getattr(response, "url", ""),
                        "status_code": status,
                        "server_header": lowered.get("server"),
                        "x_powered_by": lowered.get("x-powered-by"),
                        "all_headers": headers,
                        "generator_meta": extract_generator_meta(text),
                        "emails_found": sorted(
                            set(extract_emails_clean(text))
                            | {
                                email
                                for email in html_contacts["emails"]
                                if not is_junk_email(email)
                            }
                        ),
                        "social_links_found": social_links,
                        "phones_found": sorted(
                            set(extract_phone_numbers(text))
                            | set(html_contacts["phones"])
                        ),
                        "crypto_addresses_found": extract_crypto_addresses(text),
                        "company_ids_found": extract_company_ids(text),
                        "technologies": detect_technologies(headers, cookies, text),
                        "_html_sample": text[:200],
                        # Tutti i cookie Set-Cookie (non solo quello sopravvissuto
                        # in ``all_headers``, dove la chiave unica ne collassa
                        # diversi) e il testo visibile: senza di essi il finding
                        # WEB_COOKIES e i finding di sito non sono ricostruibili
                        # offline (caso qzxbank: i cookie Wix visti dal vivo non
                        # erano nel JSON e il finding cadeva in rigenerazione).
                        "cookies": cookies,
                        "_visible_text": _visible_text(text),
                        # Red flag di contenuto (noindex, area clienti,
                        # arbitraggio/promesse): strutturati, cosi' i
                        # finding WEB_* si ricostruiscono offline.
                        "content_red_flags": analyze_content_red_flags(
                            text, headers
                        ),
                    }
                )
                result["fallback_used"] = candidate != candidates[0]
                return ok_result(source_id, result)
            result[f"{candidate}_error"] = last_error
        reasons = []
        for key, value in result.items():
            if key.endswith("_error") and isinstance(value, str) and value:
                reason = value.replace("Il servizio il servizio", "Il sito")
                if reason not in reasons:
                    reasons.append(reason)
        return error_result(
            source_id,
            "Homepage non raggiungibile: " + ("; ".join(reasons) or "nessuna risposta"),
            data=result,
        )

    def archived_homepage(self, domain: str) -> SourceResult[dict[str, Any]]:
        """Fallback archiviato se homepage diretta irraggiungibile.

        Solo snapshot pubblici esistenti (Wayback, poi DOM urlscan):
        nessuna evasione di blocchi, nessuna nuova scansione urlscan.
        """
        return _archived_homepage(
            self.http,
            domain,
            headers=_headers(self.config),
            urlscan_api_key=self.config.urlscan_api_key,
        )

    def robots_sitemap(self, domain: str) -> SourceResult[dict[str, Any]]:
        source_id = "robots_sitemap"
        for scheme in ("https", "http"):
            response = get_response(
                self.http,
                f"{scheme}://{domain}/robots.txt",
                headers=_headers(self.config),
            )
            if response_status(response) == 200:
                return ok_result(source_id, parse_robots(response_text(response)))
            if response_status(response) != 0:
                break
        return ok_result(source_id, {})

    def domain_permutations(self, domain: str) -> SourceResult[dict[str, Any]]:
        candidates = generate_domain_permutations(domain)
        registered: list[dict[str, str]] = []
        unresolved = 0
        for candidate in candidates:
            try:
                registered.append(
                    {"domain": candidate, "resolved_ip": self.host_resolver(candidate)}
                )
            except OSError:
                unresolved += 1
        return ok_result(
            "domain_permutations",
            {
                "permutations_checked": len(candidates),
                "registered_found": registered,
                "_note": "solo le varianti effettivamente registrate sono elencate - verificare manualmente se sono collegate o coincidenze",
            },
        )


CMS_CPE_TEMPLATES = {
    "wordpress": "cpe:2.3:a:wordpress:wordpress:{version}:*:*:*:*:*:*:*",
    "joomla": "cpe:2.3:a:joomla:joomla\\!:{version}:*:*:*:*:*:*:*",
    "drupal": "cpe:2.3:a:drupal:drupal:{version}:*:*:*:*:*:*:*",
}


def build_cms_cpe(generator_string: str) -> str | None:
    match = re.match(r"([A-Za-z!]+)\D*([\d]+(?:\.[\d]+)*)", generator_string)
    if not match:
        return None
    return (
        CMS_CPE_TEMPLATES.get(match.group(1).lower().rstrip("!"), "").format(
            version=match.group(2)
        )
        or None
    )


def extract_software_signals(
    http_fingerprint: Mapping[str, Any], shodan_data: Mapping[str, Any]
) -> list[tuple[str, str]]:
    signals: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str) -> None:
        key = (kind, value.lower())
        if key not in seen:
            seen.add(key)
            signals.append((kind, value))

    cpes = shodan_data.get("cpes")
    for cpe in cpes if isinstance(cpes, list) else []:
        if isinstance(cpe, str):
            add("cpe", cpe)
    headers = (
        http_fingerprint.get("all_headers", {})
        if isinstance(http_fingerprint, Mapping)
        else {}
    )
    if not isinstance(headers, Mapping):
        headers = {}
    for header_name in (
        "x-powered-by",
        "server",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ):
        value = headers.get(header_name) or headers.get(header_name.title())
        if not value:
            continue
        for match in re.finditer(
            r"([A-Za-z][A-Za-z0-9.\-]{1,30})[/ ]v?([\d]+(?:\.[\d]+){1,3})", str(value)
        ):
            add("keyword", f"{match.group(1)} {match.group(2)}")
    generator = http_fingerprint.get("generator_meta")
    if isinstance(generator, str) and generator:
        add(
            "cpe" if build_cms_cpe(generator) else "keyword",
            build_cms_cpe(generator) or generator,
        )
    return signals[:5]


# Functional aliases used while callers are migrated in later tasks.
InfrastructureAdapter = InfrastructureSources
run_whois = InfrastructureSources.whois
run_dns = InfrastructureSources.dns
run_crtsh = InfrastructureSources.certificate_transparency
run_wayback = InfrastructureSources.wayback
run_reverse_ip = InfrastructureSources.reverse_ip
run_reverse_dns = InfrastructureSources.reverse_dns
check_abuseipdb = InfrastructureSources.reputation
run_ssl_info = InfrastructureSources.tls
query_nvd_by_cpe = InfrastructureSources.nvd_by_cpe
query_nvd_by_keyword = InfrastructureSources.nvd_by_keyword
