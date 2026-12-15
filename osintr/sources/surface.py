"""Superficie dominio passiva completa (concetti Amass/subfinder/alterx).

Aggregazione multi-fonte dei sottodomini gia' raccolti dagli scanner
(crt.sh, HackerTarget, SecurityTrails, urlscan, OTX passive DNS, URL
storici Wayback/Common Crawl, SAN certificato, theHarvester) con
provenienza per host, risoluzione DNS A/AAAA/CNAME, raggruppamento
per IP e permutazioni alterx-style prudenti verificate SOLO via DNS
con filtro wildcard. Codice proprio, nessuna libreria esterna.

Metodo dichiarato: ricognizione passiva/leggera su target pubblico.
Nessun brute force aggressivo: le permutazioni sono una lista corta
di parole comuni con limiti configurabili (default iSH-safe) e sono
marcate come generate/non osservate. Un host generato che risolve
solo per wildcard DNS NON conta come esistente.
"""

from __future__ import annotations

import re
import secrets
import urllib.parse
from typing import Any, Callable, Mapping

from ._common import SourceResult, ok_result

SOURCE_ID = "domain_surface"

MAX_HOSTS = 200
DEFAULT_PERMUTATION_LIMIT = 60
DEFAULT_RESOLVE_LIMIT = 40

# Parole comuni per permutazioni prudenti (alterx-style, lista corta).
PERMUTATION_WORDS = (
    "www", "api", "app", "admin", "dev", "staging", "stage", "test",
    "backup", "old", "new", "v2", "mail", "webmail", "vpn", "portal",
    "clienti", "cliente", "client", "clients", "account", "login",
    "auth", "dashboard", "panel", "platform", "piattaforma", "area",
    "private", "internal", "intranet", "ftp", "sftp", "ssh", "remote",
    "support", "supporto", "help", "docs", "blog", "shop", "store",
    "pay", "payment", "pagamenti", "wallet", "crypto", "trade",
    "trading", "invest", "cdn", "static", "assets", "media", "files",
    "upload", "uploads", "db", "database", "mysql", "phpmyadmin",
    "cpanel", "plesk", "webmin", "git", "gitlab", "jenkins", "ci",
    "beta", "demo", "sandbox", "prod", "production", "preprod",
    "uat", "qa", "erp", "crm", "hr", "office", "cloud", "server",
    "ns1", "ns2", "mx", "smtp", "pop", "imap", "autodiscover",
)

INTERESTING_LABELS = {
    "admin", "dev", "staging", "stage", "test", "backup", "old",
    "api", "vpn", "portal", "clienti", "client", "login", "auth",
    "dashboard", "panel", "platform", "private", "internal",
    "phpmyadmin", "cpanel", "git", "jenkins", "db", "database",
    "wallet", "crypto", "trade", "invest", "beta", "sandbox",
}

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$")

# Sezioni report -> etichetta provenienza. L'estrazione e' generica
# (host che terminano con il dominio) ma limitata a queste sezioni
# strutturate: niente stringhe libere da testo arbitrario.
_SECTION_SOURCES = (
    ("subdomains", "crt.sh (Certificate Transparency)"),
    ("hackertarget_host_search", "HackerTarget host search"),
    ("securitytrails", "SecurityTrails"),
    ("urlscan_search", "urlscan search"),
    ("otx", "OTX passive DNS"),
    ("netlas", "Netlas"),
    ("ssl", "certificato TLS (SAN)"),
    ("theharvester", "theHarvester"),
)

DnsResolver = Callable[[str, str, float], Any]


def _clean_host(value: Any, domain: str) -> str | None:
    host = str(value or "").strip().lower().rstrip(".")
    host = host.removeprefix("*.")
    if "://" in host:
        host = urllib.parse.urlparse(host).hostname or ""
    host = host.split("/")[0].split(":")[0]
    if not host or host == domain or not host.endswith("." + domain):
        return None
    if not _HOST_RE.match(host):
        return None
    return host


def _hosts_in(value: Any, domain: str, depth: int = 0) -> set[str]:
    """Host del dominio in una struttura annidata (dict/list/str)."""
    found: set[str] = set()
    if depth > 4:
        return found
    if isinstance(value, str):
        host = _clean_host(value, domain)
        if host:
            found.add(host)
        else:
            for token in re.split(r"[\s,;\"'<>]+", value):
                host = _clean_host(token, domain)
                if host:
                    found.add(host)
    elif isinstance(value, Mapping):
        for item in value.values():
            found |= _hosts_in(item, domain, depth + 1)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            found |= _hosts_in(item, domain, depth + 1)
    return found


def generate_permutations(domain: str, limit: int = DEFAULT_PERMUTATION_LIMIT) -> list[str]:
    """Candidati alterx-style prudenti: parole comuni + varianti numeriche."""
    candidates: list[str] = []
    for word in PERMUTATION_WORDS:
        candidates.append(f"{word}.{domain}")
    for word in ("api", "app", "dev", "server", "mail", "ns", "web"):
        for number in (1, 2, 3):
            candidates.append(f"{word}{number}.{domain}")
    seen: list[str] = []
    for candidate in candidates:
        if candidate not in seen:
            seen.append(candidate)
    return seen[: max(0, limit)]


def _resolve(resolver: DnsResolver | None, host: str, timeout: float) -> dict[str, Any]:
    result: dict[str, Any] = {"a": [], "aaaa": [], "cname": []}
    if resolver is None:
        return result
    for record, key in (("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname")):
        try:
            values = resolver(host, record, timeout)
        except Exception:
            values = []
        cleaned = []
        for value in values or []:
            text = str(value).strip().rstrip(".").lower()
            if not text:
                continue
            # IP CGNAT (198.18.0.0/15) = artefatto del proxy di
            # egresso, non l'indirizzo reale: mai contarlo come
            # risoluzione (verificato live sul VM: senza filtro ogni
            # permutazione risultava esistente).
            if key in ("a", "aaaa"):
                from .http_client import classify_ip
                if classify_ip(text) == "cgnat":
                    continue
            cleaned.append(text)
        result[key] = sorted(set(cleaned))
    return result


def domain_surface(
    domain: str,
    sections: Mapping[str, Any] | None = None,
    *,
    dns_resolver: DnsResolver | None = None,
    permutation_limit: int = DEFAULT_PERMUTATION_LIMIT,
    resolve_limit: int = DEFAULT_RESOLVE_LIMIT,
    dns_timeout: float = 4.0,
    main_ip: str | None = None,
    main_asn: str | None = None,
) -> SourceResult[dict[str, Any]]:
    """Superficie dominio: host osservati + permutazioni verificate DNS."""
    domain = (domain or "").strip().lower().rstrip(".")
    sections = sections or {}
    hosts: dict[str, dict[str, Any]] = {}

    def add(host: str, source: str, *, generated: bool = False,
            first_seen: str = "", last_seen: str = "") -> None:
        entry = hosts.setdefault(host, {
            "host": host, "sources": [], "generated": generated,
            "observed": not generated, "first_seen": "", "last_seen": "",
            "a": [], "aaaa": [], "cname": [], "interesting": False,
        })
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if not generated:
            entry["observed"] = True
            entry["generated"] = False
        if first_seen and (not entry["first_seen"] or first_seen < entry["first_seen"]):
            entry["first_seen"] = first_seen
        if last_seen and last_seen > entry["last_seen"]:
            entry["last_seen"] = last_seen
        label = host[: -len(domain) - 1].split(".")[-1]
        entry["interesting"] = label in INTERESTING_LABELS

    for section_name, label in _SECTION_SOURCES:
        section = sections.get(section_name)
        if isinstance(section, Mapping) and section:
            for host in _hosts_in(section, domain):
                add(host, label)
    # URL storici: host + prima/ultima vista per host.
    historical = sections.get("historical_urls")
    if isinstance(historical, Mapping):
        for entry in historical.get("urls") or []:
            if not isinstance(entry, Mapping):
                continue
            host = _clean_host(str(entry.get("url") or ""), domain)
            if host:
                add(host, "URL storici (Wayback/Common Crawl/OTX/urlscan)",
                    first_seen=str(entry.get("first_seen") or ""),
                    last_seen=str(entry.get("last_seen") or ""))

    # Wildcard DNS: label casuale di controllo. Se risolve, le
    # permutazioni che risolvono sugli stessi IP non provano nulla.
    wildcard_ips: set[str] = set()
    wildcard = False
    if dns_resolver is not None and permutation_limit > 0:
        probe = f"osintr-probe-{secrets.token_hex(6)}.{domain}"
        probe_dns = _resolve(dns_resolver, probe, dns_timeout)
        wildcard_ips = set(probe_dns["a"]) | set(probe_dns["aaaa"])
        wildcard = bool(wildcard_ips)

    permutations = generate_permutations(domain, permutation_limit)
    permutations_checked = 0
    permutations_resolved: list[str] = []
    for candidate in permutations:
        if candidate in hosts:
            continue
        permutations_checked += 1
        if dns_resolver is None:
            continue
        dns = _resolve(dns_resolver, candidate, dns_timeout)
        ips = set(dns["a"]) | set(dns["aaaa"])
        if not ips and not dns["cname"]:
            continue
        if wildcard and ips and ips <= wildcard_ips and not dns["cname"]:
            continue  # solo wildcard: non e' un host reale
        add(candidate, "permutazione generata, verificata via DNS", generated=True)
        hosts[candidate].update(dns)
        permutations_resolved.append(candidate)

    # Risoluzione DNS host osservati (limite dichiarato).
    resolved = 0
    for host in sorted(hosts):
        entry = hosts[host]
        if entry["a"] or entry["aaaa"] or entry["cname"]:
            continue
        if resolved >= resolve_limit:
            break
        entry.update(_resolve(dns_resolver, host, dns_timeout))
        resolved += 1

    ordered = sorted(
        hosts.values(),
        key=lambda e: (not e["interesting"], e["generated"], e["host"]),
    )[:MAX_HOSTS]

    by_ip: dict[str, list[str]] = {}
    for entry in ordered:
        for ip in entry["a"] + entry["aaaa"]:
            by_ip.setdefault(ip, []).append(entry["host"])
    groups = [
        {
            "ip": ip,
            "hosts": sorted(names),
            "asn": main_asn if ip == main_ip else None,
            "same_ip_as_main": ip == main_ip,
            "_note": ("stesso IP del dominio principale" if ip == main_ip
                      else "IP condiviso tra sottodomini; hosting condiviso "
                           "possibile, non prova di stesso proprietario"),
        }
        for ip, names in sorted(by_ip.items(), key=lambda kv: -len(kv[1]))
    ]

    data = {
        "domain": domain,
        "hosts": ordered,
        "host_count": len(ordered),
        "observed_count": sum(1 for e in ordered if e["observed"]),
        "generated_resolved_count": len(permutations_resolved),
        "interesting_hosts": [e["host"] for e in ordered if e["interesting"]],
        "groups_by_ip": groups,
        "wildcard_dns": wildcard,
        "permutations_checked": permutations_checked,
        "permutations_resolved": sorted(permutations_resolved),
        "resolve_limit": resolve_limit,
        "method": (
            "Passivo/leggero: aggregazione fonti pubbliche gia' raccolte "
            "(crt.sh, HackerTarget, SecurityTrails/urlscan/OTX con chiave, "
            "URL storici, SAN) + permutazioni parole comuni verificate "
            "SOLO via DNS con controllo wildcard. Nessun brute force, "
            "nessuna richiesta HTTP ai candidati generati."
        ),
        "_note": (
            "Host osservati = visti da almeno una fonte pubblica; host "
            "generati = permutazioni che risolvono in DNS (confidenza "
            "media, da verificare). IP/ASN condivisi e infrastruttura "
            "condivisa non provano stesso proprietario."
        ),
    }
    return ok_result(SOURCE_ID, data)
