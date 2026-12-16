"""Librerie opzionali: uso reale quando presenti, fallback stdlib sempre.

Il core di osintr resta solo libreria standard. Queste librerie, se
installate (``install.sh`` le propone come gruppo opzionale, oppure
``pip install 'osintr[libs]'``), migliorano precisione e pulizia dei
dati; se mancano, ogni funzione ripiega sul comportamento storico:

- ``dnspython``: record DNS completi (MX/TXT/NS/CNAME formattati bene);
  senza, solo A via sistema + fallback DoH (vedi sources/infrastructure).
- ``tldextract``: dominio registrabile corretto anche con suffissi
  composti (com.br, co.uk) usando lo snapshot PSL incorporato, MAI rete
  (``suffix_list_urls=()``: su iSH offline non deve provare a scaricare);
  senza, euristica con lista di suffissi composti noti.
- ``phonenumbers``: validazione/tipo/operatore/regione telefoni;
  senza, regole stdlib esistenti.
- ``beautifulsoup4`` + ``soupsieve`` (parser ``html.parser`` stdlib,
  niente lxml): estrazione contatti/link dagli attributi HTML
  (mailto:, tel:, href); senza soupsieve bs4 stampa UserWarning;
  senza entrambi, regex + html.parser.
- ``rapidfuzz``: similarita' nomi societa'/persone per correlazioni
  deboli "nome simile da verificare"; senza, difflib. Soglie prudenti:
  un nome simile e' un candidato, mai una prova (omonimia).
- ``networkx``: centralita' del grafo pivot/correlazioni; senza,
  centralita' di grado calcolata in stdlib (stesso significato pratico
  per grafi piccoli). Puro Python, ma e' la piu' pesante del gruppo:
  su iSH puo' mancare senza perdere nulla di essenziale.
"""

from __future__ import annotations
from .analysis.html_text import html_to_text

import difflib
import importlib.util
import re
import unicodedata
from html.parser import HTMLParser
from typing import Any, Mapping, Sequence
from urllib.parse import urljoin

__all__ = [
    "OPTIONAL_LIBRARIES",
    "library_status",
    "domain_parts",
    "registrable_domain",
    "name_similarity",
    "similar_name_pairs",
    "extract_html_contacts",
    "dns_records",
    "phone_details",
    "graph_centrality",
]

# chiave, modulo importabile, pacchetto pip, cosa abilita (italiano), nota iSH
OPTIONAL_LIBRARIES: tuple[dict[str, Any], ...] = (
    {
        "key": "dnspython",
        "module": "dns",
        "pip": "dnspython",
        "enables": "record DNS completi MX/TXT/NS/CNAME formattati correttamente",
        "ish": "puro Python, installabile su iSH",
    },
    {
        "key": "tldextract",
        "module": "tldextract",
        "pip": "tldextract",
        "enables": "dominio registrabile corretto con suffissi composti (com.br, co.uk), snapshot offline",
        "ish": "puro Python, snapshot PSL incorporato: nessuna rete richiesta",
    },
    {
        "key": "phonenumbers",
        "module": "phonenumbers",
        "pip": "phonenumbers",
        "enables": "validazione telefoni con tipo linea, operatore e regione",
        "ish": "puro Python, installabile su iSH",
    },
    {
        "key": "beautifulsoup4",
        "module": "bs4",
        "modules": ("bs4", "soupsieve"),
        "pip": "beautifulsoup4 'soupsieve>=2.6,<3' 'python-dateutil>=2.8.1,<4'",
        "enables": "estrazione contatti/link dagli attributi HTML (mailto:, tel:, href)",
        "ish": "puro Python con parser html.parser stdlib (niente lxml)",
    },
    {
        "key": "rapidfuzz",
        "module": "rapidfuzz",
        "pip": "rapidfuzz",
        "enables": "similarita' nomi societa'/persone per correlazioni deboli da verificare",
        "ish": "ha parti compilate: su iSH/Alpine puo' non installarsi, fallback difflib attivo",
    },
    {
        "key": "networkx",
        "module": "networkx",
        "pip": "networkx",
        "enables": "centralita' dei nodi nel grafo pivot/correlazioni",
        "ish": "puro Python ma pesante: su iSH puo' mancare, fallback stdlib equivalente",
    },
)


def _available(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def library_status(
    available: Mapping[str, bool] | None = None,
) -> list[dict[str, Any]]:
    """Stato delle librerie opzionali (iniettabile per i test)."""

    result = []
    for lib in OPTIONAL_LIBRARIES:
        if available is not None and lib["key"] in available:
            present = bool(available[lib["key"]])
        else:
            present = all(_available(module) for module in lib.get("modules", (lib["module"],)))
        result.append({**lib, "present": present})
    return result


# ---------------------------------------------------------------- domini

# Suffissi composti frequenti per il fallback senza tldextract.
_COMPOUND_SUFFIXES = frozenset(
    {
        "com.br", "net.br", "org.br", "gov.br", "co.uk", "org.uk", "ac.uk",
        "com.au", "net.au", "co.nz", "com.mx", "com.ar", "com.co", "com.pe",
        "com.ve", "co.jp", "co.kr", "com.cn", "com.tw", "com.hk", "com.sg",
        "co.in", "com.tr", "co.za", "com.pl", "com.pt", "com.es", "gov.it",
    }
)

_TLDEXTRACT = None
_TLDEXTRACT_TRIED = False


def _tldextract():
    global _TLDEXTRACT, _TLDEXTRACT_TRIED
    if not _TLDEXTRACT_TRIED:
        _TLDEXTRACT_TRIED = True
        try:
            import tldextract

            # suffix_list_urls=() => solo snapshot incorporato, zero rete.
            _TLDEXTRACT = tldextract.TLDExtract(suffix_list_urls=())
        except Exception:
            _TLDEXTRACT = None
    return _TLDEXTRACT


def _clean_host(host: Any) -> str:
    text = str(host or "").strip().lower()
    text = re.sub(r"^https?://", "", text).split("/", 1)[0].split(":", 1)[0]
    return text.rstrip(".")


def domain_parts(host: Any) -> dict[str, str]:
    """(sottodominio, dominio, suffisso) con tldextract o euristica."""

    cleaned = _clean_host(host)
    extractor = _tldextract()
    if extractor is not None and cleaned:
        try:
            parts = extractor(cleaned)
            if parts.domain and parts.suffix:
                return {
                    "subdomain": parts.subdomain or "",
                    "domain": parts.domain,
                    "suffix": parts.suffix,
                }
        except Exception:
            pass
    labels = [label for label in cleaned.split(".") if label]
    if len(labels) >= 3 and ".".join(labels[-2:]) in _COMPOUND_SUFFIXES:
        return {
            "subdomain": ".".join(labels[:-3]),
            "domain": labels[-3],
            "suffix": ".".join(labels[-2:]),
        }
    if len(labels) >= 2:
        return {
            "subdomain": ".".join(labels[:-2]),
            "domain": labels[-2],
            "suffix": labels[-1],
        }
    return {"subdomain": "", "domain": cleaned, "suffix": ""}


def registrable_domain(host: Any) -> str:
    """Dominio registrabile (eTLD+1): app.esempio.com.br -> esempio.com.br."""

    parts = domain_parts(host)
    if parts["domain"] and parts["suffix"]:
        return f"{parts['domain']}.{parts['suffix']}"
    return _clean_host(host)


# ---------------------------------------------------------------- nomi

def _normalize_name(name: Any) -> str:
    text = unicodedata.normalize("NFKD", str(name or ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = re.sub(r"[^A-Za-z0-9 ]+", " ", text.upper())
    return re.sub(r"\s+", " ", text).strip()


def name_similarity(first: Any, second: Any) -> float:
    """Similarita' 0-100 tra nomi, prudente con sottoinsiemi di token.

    "ANTONIO EXEMPLO SINTETICO" vs "ANTONIO EXEMPLO SINTETICO OLIVEIRA" deve
    risultare candidato (stessa persona plausibile da verificare), mentre
    nomi generici corti non devono mai superare la soglia da soli.
    """

    a, b = _normalize_name(first), _normalize_name(second)
    if not a or not b:
        return 0.0
    if a == b:
        return 100.0
    tokens_a, tokens_b = a.split(), b.split()
    if len(tokens_a) < 2 or len(tokens_b) < 2:
        return 0.0
    try:
        from rapidfuzz import fuzz

        score = max(
            fuzz.token_sort_ratio(a, b),
            fuzz.token_set_ratio(a, b) * 0.97,
            fuzz.ratio(a, b),
        )
    except Exception:
        score = max(
            difflib.SequenceMatcher(None, a, b).ratio() * 100,
            difflib.SequenceMatcher(
                None, " ".join(sorted(tokens_a)), " ".join(sorted(tokens_b))
            ).ratio()
            * 100,
        )
        # Sottoinsieme di token (nome breve dentro nome lungo): candidato.
        if set(tokens_a) <= set(tokens_b) or set(tokens_b) <= set(tokens_a):
            score = max(score, 95.0)
    return round(float(score), 1)


def similar_name_pairs(
    names: Sequence[str], *, threshold: float = 90.0
) -> list[dict[str, Any]]:
    """Coppie di nomi simili ma non identici (candidati, non prove)."""

    unique = sorted({_normalize_name(name) for name in names if _normalize_name(name)})
    pairs = []
    for index, first in enumerate(unique):
        for second in unique[index + 1 :]:
            score = name_similarity(first, second)
            if score >= threshold:
                pairs.append(
                    {"names": [first, second], "similarity": score}
                )
    pairs.sort(key=lambda item: -item["similarity"])
    return pairs


# ---------------------------------------------------------------- HTML

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key in {"href", "src"} and value:
                self.hrefs.append(value)


def extract_html_contacts(html: str, base_url: str = "") -> dict[str, Any]:
    """Email/telefoni/link da HTML: attributi prima, testo poi.

    Con beautifulsoup4 legge gli attributi veri (mailto:, tel:, href);
    senza, html.parser stdlib fa lo stesso lavoro sugli attributi e le
    regex coprono il testo. Script/style esclusi dal testo visibile.
    """

    hrefs: list[str] = []
    visible_text = ""
    try:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html or "", "html.parser")
        for tag in soup.find_all(True):
            for attr in ("href", "src"):
                value = tag.get(attr)
                if value:
                    hrefs.append(str(value))
        for tag in soup(["script", "style"]):
            tag.decompose()
        visible_text = soup.get_text(" ")
        engine = "beautifulsoup4"
    except Exception:
        parser = _LinkParser()
        try:
            parser.feed(html or "")
        except Exception:
            pass
        hrefs = parser.hrefs
        visible_text = html_to_text(html or "")
        engine = "stdlib"

    emails: set[str] = set()
    phones: set[str] = set()
    links: set[str] = set()
    for href in hrefs:
        lowered = href.strip().lower()
        if lowered.startswith("mailto:"):
            address = href[7:].split("?", 1)[0].strip().lower()
            if _EMAIL_RE.fullmatch(address):
                emails.add(address)
        elif lowered.startswith("tel:"):
            number = re.sub(r"[^\d+]", "", href[4:])
            if len(re.sub(r"\D", "", number)) >= 7:
                phones.add(number)
        elif lowered.startswith(("http://", "https://", "/", ".")):
            links.add(urljoin(base_url, href) if base_url else href)
    emails.update(match.lower() for match in _EMAIL_RE.findall(visible_text))
    return {
        "emails": sorted(emails),
        "phones": sorted(phones),
        "links": sorted(links),
        "engine": engine,
    }


# ---------------------------------------------------------------- DNS

def dns_records(domain: str, record_type: str, timeout: float = 5.0) -> list[str] | None:
    """Record DNS via dnspython, formattati; None se libreria assente.

    Solleva l'eccezione DNS originale (NXDOMAIN/timeout) come faceva il
    codice storico: i chiamanti la traducono in italiano.
    """

    try:
        import dns.resolver
    except ImportError:
        return None
    answers = dns.resolver.resolve(domain, record_type, lifetime=timeout)
    values: list[str] = []
    for answer in answers:
        if record_type == "MX":
            values.append(f"{answer.preference} {str(answer.exchange).rstrip('.')}")
        elif record_type == "TXT":
            strings = getattr(answer, "strings", None)
            if strings:
                values.append(b"".join(strings).decode("utf-8", "replace"))
            else:
                values.append(str(answer).strip('"'))
        elif record_type in {"NS", "CNAME"}:
            values.append(str(answer).rstrip("."))
        else:
            values.append(str(answer))
    return values


# ---------------------------------------------------------------- telefoni

def phone_details(number: str) -> dict[str, Any]:
    """Dettagli telefono con phonenumbers; fallback stdlib onesto."""

    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder
        from phonenumbers import timezone as pn_timezone
    except ImportError:
        digits = re.sub(r"\D", "", str(number or ""))
        return {
            "engine": "stdlib",
            "valid": None,
            "possible": 7 <= len(digits) <= 15,
            "e164_format": ("+" + digits) if digits else "",
            "note": (
                "phonenumbers non installata: validazione completa "
                "(tipo linea, operatore, regione) non disponibile; "
                "installala con: pip install phonenumbers"
            ),
        }
    try:
        parsed = phonenumbers.parse(str(number), None)
    except Exception as exc:
        return {"engine": "phonenumbers", "valid": False, "error": str(exc)}
    return {
        "engine": "phonenumbers",
        "valid": phonenumbers.is_valid_number(parsed),
        "possible": phonenumbers.is_possible_number(parsed),
        "country_code": parsed.country_code,
        "region_code": phonenumbers.region_code_for_number(parsed),
        "region": geocoder.description_for_number(parsed, "it"),
        "carrier": carrier.name_for_number(parsed, "it"),
        "line_type_code": int(phonenumbers.number_type(parsed)),
        "timezones": list(pn_timezone.time_zones_for_number(parsed)),
        "e164_format": phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.E164
        ),
        "international_format": phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        ),
    }


# ---------------------------------------------------------------- grafo

def graph_centrality(
    nodes: Sequence[str], edges: Sequence[tuple[str, str]]
) -> dict[str, Any]:
    """Centralita' dei nodi del grafo pivot/correlazioni.

    Con networkx: degree centrality + betweenness (grafi piccoli).
    Senza: degree centrality stdlib. In entrambi i casi e' un aiuto a
    capire quale nodo collega di piu', non una prova di collegamento.
    """

    node_list = list(dict.fromkeys(str(node) for node in nodes if str(node)))
    if not node_list:
        return {"engine": "stdlib", "centrality": {}, "top": []}
    try:
        import networkx as nx

        graph = nx.Graph()
        graph.add_nodes_from(node_list)
        graph.add_edges_from(
            (str(a), str(b)) for a, b in edges if str(a) != str(b)
        )
        degree = nx.degree_centrality(graph)
        betweenness = (
            nx.betweenness_centrality(graph) if len(node_list) > 2 else {}
        )
        centrality = {
            node: {
                "degree": round(degree.get(node, 0.0), 4),
                "betweenness": round(betweenness.get(node, 0.0), 4),
            }
            for node in node_list
        }
        engine = "networkx"
    except Exception:
        counts = {node: 0 for node in node_list}
        seen_edges: set[tuple[str, str]] = set()
        for a, b in edges:
            pair = tuple(sorted((str(a), str(b))))
            if pair[0] == pair[1] or pair in seen_edges:
                continue
            seen_edges.add(pair)
            for node in pair:
                if node in counts:
                    counts[node] += 1
        denom = max(1, len(node_list) - 1)
        centrality = {
            node: {"degree": round(count / denom, 4), "betweenness": None}
            for node, count in counts.items()
        }
        engine = "stdlib"
    top = sorted(
        centrality.items(), key=lambda item: -item[1]["degree"]
    )[:5]
    return {
        "engine": engine,
        "centrality": centrality,
        "top": [
            {"node": node, **values} for node, values in top if values["degree"] > 0
        ],
    }
