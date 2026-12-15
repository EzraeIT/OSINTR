"""Analisi di domini e infrastrutture di hosting da dati forniti.

Questo modulo lavora SOLO su dati gia' acquisiti (dataset di sottodomini,
record di hosting, eventi storici) passati dal chiamante: non esegue
risoluzioni DNS, richieste WHOIS o altro accesso di rete. Per l'acquisizione
vedere ``sources/infrastructure.py`` (che gia' copre sottodomini da CT,
permutazioni typosquat con risoluzione e reverse IP).

LIMITI INTERPRETATIVI (validi per tutto il modulo)
--------------------------------------------------
- Hosting condiviso, IP condivisi e certificati condivisi NON sono prove di
  proprieta' comune tra domini: migliaia di siti non collegati possono
  condividere lo stesso IP, ASN o provider.
- La somiglianza tra nomi di dominio e' un indicatore di possibile
  typosquatting, non una prova di intento malevolo o di collegamento: un
  dominio simile puo' appartenere a un soggetto legittimo e non collegato.
- I dati storici (WHOIS, DNS passivo) sono incompleti per natura e dipendono
  dalla fonte che li ha forniti: assenza di un evento non prova che non sia
  avvenuto.
- Tutti i risultati sono indicatori per la revisione manuale, non verdetti.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "LIMITS",
    "DomainHistory",
    "DomainSimilarity",
    "HistoryEvent",
    "HostingAnalysis",
    "HostingRecord",
    "SubdomainAnalysis",
    "TyposquatFinding",
    "analyze_hosting",
    "analyze_subdomains",
    "classify_typosquat_variant",
    "detect_typosquats",
    "domain_similarity",
    "generate_typosquat_variants",
    "levenshtein_distance",
    "normalize_domain",
    "summarize_domain_history",
]

LIMITS = (
    "Hosting condiviso, IP condivisi e certificati condivisi NON sono prove di "
    "proprieta' comune tra domini. Somiglianza tra domini e dati storici sono "
    "indicatori per la revisione manuale, non verdetti."
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HISTORY_EVENT_TYPES = (
    "registered",
    "registrar_change",
    "nameserver_change",
    "expiry",
    "owner_change",
    "dns_change",
    "other",
)


def _require_str(value: Any, nome: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{nome} non valido: attesa stringa non vuota")
    return value.strip()


def normalize_domain(value: Any) -> str:
    """Normalizza e valida un nome di dominio (minuscole, senza punto finale).

    Solleva ValueError per stringhe vuote, indirizzi IP, etichette non
    valide, domini senza TLD o oltre 253 caratteri.
    """
    raw = _require_str(value, "dominio").lower().rstrip(".")
    if len(raw) > 253 or not raw:
        raise ValueError(f"dominio non valido: {value!r}")
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        raise ValueError(f"dominio non valido: {value!r} e' un indirizzo IP")
    labels = raw.split(".")
    if len(labels) < 2:
        raise ValueError(f"dominio non valido (manca il TLD): {value!r}")
    if not re.fullmatch(r"[a-z]{2,}", labels[-1]):
        raise ValueError(f"dominio non valido (TLD non valido): {value!r}")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValueError(f"dominio non valido (etichetta {label!r}): {value!r}")
    return raw


def _registrable_part(domain: str) -> str:
    """Parte del dominio senza suffisso (es. ``example`` da ``example.com``,
    ``app.example`` da ``app.example.com.br`` con tldextract o euristica)."""
    from ..optional_libs import domain_parts

    parts = domain_parts(domain)
    if parts["domain"]:
        return ".".join(
            part for part in (parts["subdomain"], parts["domain"]) if part
        )
    return domain.rsplit(".", 1)[0]


# ---------------------------------------------------------------------------
# Similarita' tra domini (Levenshtein)
# ---------------------------------------------------------------------------


def levenshtein_distance(a: str, b: str) -> int:
    """Distanza di Levenshtein tra due stringhe (programmazione dinamica).

    Solleva ValueError se gli argomenti non sono stringhe.
    """
    if not isinstance(a, str) or not isinstance(b, str):
        raise ValueError("argomenti non validi: attese stringhe")
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (0 if char_a == char_b else 1),
                )
            )
        previous = current
    return previous[-1]


@dataclass(frozen=True)
class DomainSimilarity:
    """Confronto quantitativo tra due domini."""

    domain_a: str
    domain_b: str
    distance: int
    similarity: float
    is_similar: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_a": self.domain_a,
            "domain_b": self.domain_b,
            "distance": self.distance,
            "similarity": self.similarity,
            "is_similar": self.is_similar,
        }


def domain_similarity(a: str, b: str, threshold: float = 0.8) -> DomainSimilarity:
    """Confronta due domini: distanza di Levenshtein e similarita' 0-1.

    La similarita' e' ``1 - distanza / lunghezza_massima`` sul nome completo
    normalizzato. ``is_similar`` e' True sopra ``threshold`` (0-1). Un valore
    alto indica somiglianza testuale, non un collegamento reale.
    """
    first = normalize_domain(a)
    second = normalize_domain(b)
    if not 0 < threshold <= 1:
        raise ValueError("threshold non valida: attesa tra 0 (escluso) e 1")
    distance = levenshtein_distance(first, second)
    longest = max(len(first), len(second))
    similarity = round(1 - distance / longest, 4) if longest else 1.0
    return DomainSimilarity(
        domain_a=first,
        domain_b=second,
        distance=distance,
        similarity=similarity,
        is_similar=similarity >= threshold,
    )


# ---------------------------------------------------------------------------
# Analisi di dataset di sottodomini
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubdomainAnalysis:
    """Statistiche descrittive su un dataset di sottodomini fornito."""

    base_domain: str
    total: int
    unique_count: int
    unique_subdomains: tuple[str, ...]
    depth_counts: Mapping[str, int]
    top_labels: tuple[tuple[str, int], ...]
    numeric_label_count: int
    hyphenated_count: int
    long_label_count: int
    suspicious: tuple[str, ...]
    wildcard_suspected: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_domain": self.base_domain,
            "total": self.total,
            "unique_count": self.unique_count,
            "unique_subdomains": list(self.unique_subdomains),
            "depth_counts": dict(self.depth_counts),
            "top_labels": [list(pair) for pair in self.top_labels],
            "numeric_label_count": self.numeric_label_count,
            "hyphenated_count": self.hyphenated_count,
            "long_label_count": self.long_label_count,
            "suspicious": list(self.suspicious),
            "wildcard_suspected": self.wildcard_suspected,
            "notes": list(self.notes),
        }


def analyze_subdomains(
    subdomains: Iterable[str], base_domain: str
) -> SubdomainAnalysis:
    """Analizza un dataset di sottodomini gia' raccolto (es. da CT log).

    Ogni voce deve essere un sottodominio di ``base_domain``; voci estranee
    o non valide sollevano ValueError. ``suspicious`` elenca etichette
    anomale (molto lunghe, con cifre e trattini, o con sequenze casuali
    apparenti): sono spunti di verifica, non prove di abuso. Un numero
    molto alto di sottodomini unici con etichette dall'aspetto casuale fa
    sospettare un DNS wildcard, da confermare con una risoluzione diretta.
    """
    base = normalize_domain(base_domain)
    if isinstance(subdomains, (str, bytes)) or not isinstance(subdomains, Iterable):
        raise ValueError("subdomains non valido: attesa sequenza di stringhe")
    raw = list(subdomains)
    if not raw:
        raise ValueError("subdomains non valido: sequenza vuota")
    unique: set[str] = set()
    for entry in raw:
        candidate = normalize_domain(entry)
        if candidate != base and not candidate.endswith("." + base):
            raise ValueError(
                f"sottodominio {entry!r} non appartiene a {base!r}"
            )
        unique.add(candidate)
    labels_counter: Counter[str] = Counter()
    depth_counter: Counter[int] = Counter()
    numeric = hyphenated = long_labels = 0
    suspicious: list[str] = []
    for name in unique:
        prefix = name[: -len(base) - 1] if name != base else ""
        labels = prefix.split(".") if prefix else []
        depth_counter[len(labels)] += 1
        for label in labels:
            labels_counter[label] += 1
            if any(ch.isdigit() for ch in label):
                numeric += 1
            if "-" in label:
                hyphenated += 1
            if len(label) > 20:
                long_labels += 1
                suspicious.append(name)
            elif len(label) >= 12 and sum(ch.isdigit() for ch in label) >= 4:
                suspicious.append(name)
    wildcard = len(unique) >= 50 and (numeric / max(len(unique), 1)) > 0.5
    notes = [
        "Dataset fornito dal chiamante: la completezza dipende dalla fonte "
        "(es. CT log, DNS passivo) e non e' verificata qui.",
    ]
    if wildcard:
        notes.append(
            "Molti sottodomini con etichette numeriche: possibile DNS wildcard, "
            "da confermare con risoluzione diretta prima di trarre conclusioni."
        )
    return SubdomainAnalysis(
        base_domain=base,
        total=len(raw),
        unique_count=len(unique),
        unique_subdomains=tuple(sorted(unique)),
        depth_counts={str(k): v for k, v in sorted(depth_counter.items())},
        top_labels=tuple(labels_counter.most_common(10)),
        numeric_label_count=numeric,
        hyphenated_count=hyphenated,
        long_label_count=long_labels,
        suspicious=tuple(sorted(set(suspicious))),
        wildcard_suspected=wildcard,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Typosquatting detector
# ---------------------------------------------------------------------------


def _is_transposition(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    return (
        len(diffs) == 2
        and diffs[1] == diffs[0] + 1
        and a[diffs[0]] == b[diffs[1]]
        and a[diffs[1]] == b[diffs[0]]
    )


def classify_typosquat_variant(base_domain: str, candidate: str) -> str:
    """Classifica la relazione tra un candidato e il dominio base.

    Tipi: ``identical``, ``tld_swap`` (stesso nome, TLD diverso),
    ``subdomain_addition`` (il base compare come sottodominio),
    ``omission``, ``insertion``, ``substitution``, ``transposition``,
    ``duplication`` (carattere raddoppiato), ``hyphenation``,
    ``homoglyph_like`` (caratteri non ASCII) o ``unrelated``.
    La classificazione descrive la forma, non l'intento.
    """
    base = normalize_domain(base_domain)
    other = normalize_domain(candidate)
    if other == base:
        return "identical"
    if any(ord(ch) > 127 for ch in other):
        return "homoglyph_like"
    if other.endswith("." + base):
        return "subdomain_addition"
    base_name, _, base_tld = base.rpartition(".")
    other_name, _, other_tld = other.rpartition(".")
    if base_name == other_name and base_tld != other_tld:
        return "tld_swap"
    if "-" in other_name and other_name.replace("-", "") == base_name.replace("-", ""):
        return "hyphenation"
    if _is_transposition(base_name, other_name):
        return "transposition"
    if len(other_name) == len(base_name) + 1:
        for i in range(len(other_name)):
            if other_name[:i] + other_name[i + 1 :] == base_name:
                doubled = i > 0 and other_name[i] == other_name[i - 1]
                return "duplication" if doubled else "insertion"
    if len(other_name) == len(base_name) - 1:
        for i in range(len(base_name)):
            if base_name[:i] + base_name[i + 1 :] == other_name:
                return "omission"
    if len(other_name) == len(base_name):
        diffs = sum(1 for x, y in zip(base_name, other_name) if x != y)
        if diffs == 1:
            return "substitution"
    return "unrelated"


@dataclass(frozen=True)
class TyposquatFinding:
    """Un dominio candidato valutato rispetto al dominio base."""

    candidate: str
    kind: str
    distance: int
    similarity: float
    risk: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate": self.candidate,
            "kind": self.kind,
            "distance": self.distance,
            "similarity": self.similarity,
            "risk": self.risk,
        }


def _risk_for(kind: str, similarity: float) -> str:
    if kind in ("identical", "subdomain_addition", "tld_swap"):
        return "alto" if similarity >= 0.6 else "medio"
    if kind == "unrelated":
        return "basso"
    if similarity >= 0.85:
        return "alto"
    if similarity >= 0.7:
        return "medio"
    return "basso"


def detect_typosquats(
    base_domain: str, candidates: Iterable[str]
) -> list[TyposquatFinding]:
    """Valuta candidati forniti rispetto al dominio base.

    Non risolve DNS e non verifica registrazioni: indica solo quali nomi
    assomigliano al base e in che modo. Il ``risk`` e' una priorita' di
    verifica manuale, non un giudizio di malevolenza.
    """
    base = normalize_domain(base_domain)
    if isinstance(candidates, (str, bytes)) or not isinstance(candidates, Iterable):
        raise ValueError("candidates non valido: attesa sequenza di stringhe")
    findings: list[TyposquatFinding] = []
    for entry in candidates:
        candidate = normalize_domain(entry)
        kind = classify_typosquat_variant(base, candidate)
        comparison = domain_similarity(base, candidate)
        findings.append(
            TyposquatFinding(
                candidate=candidate,
                kind=kind,
                distance=comparison.distance,
                similarity=comparison.similarity,
                risk=_risk_for(kind, comparison.similarity),
            )
        )
    order = {"alto": 0, "medio": 1, "basso": 2}
    findings.sort(key=lambda item: (order[item.risk], -item.similarity, item.candidate))
    return findings


def generate_typosquat_variants(domain: str, max_variants: int = 200) -> tuple[str, ...]:
    """Genera varianti tipografiche pure del dominio (nessuna verifica).

    Tecniche: omissione di un carattere, trasposizione di due caratteri
    adiacenti, raddoppio di un carattere, inserimento di trattino. Il
    risultato e' un elenco di nomi da verificare altrove (es. risoluzione
    DNS in ``sources``): la generazione non prova che siano registrati.
    """
    base = normalize_domain(domain)
    if max_variants <= 0:
        raise ValueError("max_variants non valido: atteso intero > 0")
    name, _, tld = base.rpartition(".")
    variants: set[str] = set()
    for i in range(len(name)):
        variants.add(name[:i] + name[i + 1 :])  # omissione
        if i + 1 < len(name):
            swapped = name[:i] + name[i + 1] + name[i] + name[i + 2 :]
            variants.add(swapped)  # trasposizione
        variants.add(name[:i] + name[i] + name[i:])  # raddoppio
        if 0 < i < len(name):
            variants.add(name[:i] + "-" + name[i:])  # trattino
    variants.discard(name)
    variants.discard("")
    return tuple(sorted(f"{variant}.{tld}" for variant in variants)[:max_variants])


# ---------------------------------------------------------------------------
# Hosting intelligence (da dati forniti)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HostingRecord:
    """Un'osservazione di hosting fornita: dominio, IP, provider dichiarato."""

    domain: str
    ip: str
    provider: str | None = None
    asn: str | None = None
    country: str | None = None
    source: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "domain", normalize_domain(self.domain))
        raw_ip = _require_str(self.ip, "ip")
        try:
            parsed = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise ValueError(f"ip non valido: {raw_ip!r}") from None
        object.__setattr__(self, "ip", str(parsed))
        for key in ("provider", "asn", "country", "source"):
            value = getattr(self, key)
            if value is None:
                continue
            if not isinstance(value, str):
                raise ValueError(f"{key} non valido: attesa stringa")
            object.__setattr__(self, key, value.strip() or None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "ip": self.ip,
            "provider": self.provider,
            "asn": self.asn,
            "country": self.country,
            "source": self.source,
        }


@dataclass(frozen=True)
class HostingAnalysis:
    """Sintesi di record di hosting forniti, con avvisi interpretativi."""

    total_records: int
    domains: tuple[str, ...]
    providers: Mapping[str, int]
    ips: Mapping[str, tuple[str, ...]]
    shared_ips: Mapping[str, tuple[str, ...]]
    countries: Mapping[str, int]
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_records": self.total_records,
            "domains": list(self.domains),
            "providers": dict(self.providers),
            "ips": {ip: list(domains) for ip, domains in self.ips.items()},
            "shared_ips": {ip: list(domains) for ip, domains in self.shared_ips.items()},
            "countries": dict(self.countries),
            "notes": list(self.notes),
        }


def analyze_hosting(records: Iterable[HostingRecord]) -> HostingAnalysis:
    """Riassume record di hosting forniti: provider, IP e co-locazioni.

    Gli IP condivisi da piu' domini vengono elencati come tali, con
    l'avviso esplicito che la co-locazione NON prova un collegamento tra
    i domini: e' normale in hosting condiviso, CDN e cloud.
    """
    if isinstance(records, (str, bytes)) or not isinstance(records, Iterable):
        raise ValueError("records non valido: attesa sequenza di HostingRecord")
    items = list(records)
    if not items:
        raise ValueError("records non valido: sequenza vuota")
    for item in items:
        if not isinstance(item, HostingRecord):
            raise ValueError("records non valido: attesi HostingRecord")
    providers: Counter[str] = Counter()
    countries: Counter[str] = Counter()
    by_ip: dict[str, list[str]] = {}
    for item in items:
        providers[item.provider or "sconosciuto"] += 1
        if item.country:
            countries[item.country] += 1
        by_ip.setdefault(item.ip, []).append(item.domain)
    ips = {ip: tuple(sorted(set(domains))) for ip, domains in by_ip.items()}
    shared = {ip: domains for ip, domains in ips.items() if len(domains) > 1}
    notes = [
        "IP condivisi, ASN e provider condivisi NON sono prove di proprieta' "
        "comune: la co-locazione e' normale in hosting condiviso, CDN e cloud.",
        "Incrociare con altri segnali indipendenti (registrant, nameserver, "
        "contenuti) prima di considerare significativo un raggruppamento.",
    ]
    if shared:
        notes.append(
            f"{len(shared)} IP ospitano piu' di un dominio nel dataset fornito."
        )
    return HostingAnalysis(
        total_records=len(items),
        domains=tuple(sorted({item.domain for item in items})),
        providers=dict(providers),
        ips=ips,
        shared_ips=shared,
        countries=dict(countries),
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Domain history connector (struttura dati per dati storici forniti)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HistoryEvent:
    """Un evento storico di un dominio, cosi' come riportato dalla fonte."""

    date: date
    event_type: str
    detail: str
    source: str = ""

    def __post_init__(self) -> None:
        raw_date = self.date
        if isinstance(raw_date, datetime):
            parsed_date = raw_date.date()
        elif isinstance(raw_date, date):
            parsed_date = raw_date
        elif isinstance(raw_date, str) and raw_date.strip():
            try:
                parsed_date = date.fromisoformat(raw_date.strip())
            except ValueError:
                raise ValueError(
                    f"date non valida: attesa data ISO 8601, ricevuto {raw_date!r}"
                ) from None
        else:
            raise ValueError("date non valida: attesa data o stringa ISO 8601")
        object.__setattr__(self, "date", parsed_date)
        event_type = _require_str(self.event_type, "event_type").lower()
        if event_type not in _HISTORY_EVENT_TYPES:
            raise ValueError(
                f"event_type non valido: {event_type!r} "
                f"(attesi: {', '.join(_HISTORY_EVENT_TYPES)})"
            )
        object.__setattr__(self, "event_type", event_type)
        object.__setattr__(self, "detail", _require_str(self.detail, "detail"))
        if not isinstance(self.source, str):
            raise ValueError("source non valido: attesa stringa")

    def to_dict(self) -> dict[str, Any]:
        return {
            "date": self.date.isoformat(),
            "event_type": self.event_type,
            "detail": self.detail,
            "source": self.source,
        }


@dataclass(frozen=True)
class DomainHistory:
    """Storia nota di un dominio, con i limiti della fonte dichiarati."""

    domain: str
    events: tuple[HistoryEvent, ...] = ()
    limitations: str = (
        "Dati storici forniti da fonti terze (WHOIS storico, DNS passivo): "
        "copertura incompleta, possibili lacune e ritardi. L'assenza di un "
        "evento non prova che non sia avvenuto; le date sono quelle dichiarate "
        "dalla fonte. Hosting/IP/certificati condivisi non provano proprieta' comune."
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "domain", normalize_domain(self.domain))
        ordered = tuple(sorted(self.events, key=lambda event: event.date))
        object.__setattr__(self, "events", ordered)

    @property
    def first_seen(self) -> date | None:
        return self.events[0].date if self.events else None

    @property
    def last_seen(self) -> date | None:
        return self.events[-1].date if self.events else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "events": [event.to_dict() for event in self.events],
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "limitations": self.limitations,
        }


def summarize_domain_history(history: DomainHistory) -> dict[str, Any]:
    """Riassume una storia di dominio: conteggi per tipo e intervallo coperto.

    Le conclusioni restano descrittive: un cambio di registrar o di
    nameserver e' un fatto riportato dalla fonte, non prova di cambio di
    proprieta'.
    """
    if not isinstance(history, DomainHistory):
        raise ValueError("history non valida: atteso DomainHistory")
    counts: Counter[str] = Counter(event.event_type for event in history.events)
    return {
        "domain": history.domain,
        "event_count": len(history.events),
        "events_by_type": dict(counts),
        "first_seen": history.first_seen.isoformat() if history.first_seen else None,
        "last_seen": history.last_seen.isoformat() if history.last_seen else None,
        "registrar_changes": counts.get("registrar_change", 0),
        "nameserver_changes": counts.get("nameserver_change", 0),
        "owner_changes": counts.get("owner_change", 0),
        "limitations": history.limitations,
    }
