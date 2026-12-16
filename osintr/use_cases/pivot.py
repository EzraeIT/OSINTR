"""Pivot automatico a cascata (modello SpiderFoot pub/sub, in piccolo).

Da un target iniziale il motore estrae le entita' collegate dai risultati
gia' prodotti dagli scanner esistenti (email, telefoni, domini, CNPJ,
NIF PT, Partite IVA, wallet, username, persone strutturate da registro)
e le scansiona automaticamente, con profondita', numero massimo di
target e budget di tempo controllati.

Regole di onesta' (vedi VERDICT_RULES.md, sezione pivot):

* ogni entita' porta provenienza (target e sezione/fonte), confidenza e
  motivo del pivot: nessun collegamento nasce da una stringa generica;
* le persone si pivotano solo da dati strutturati (soci/gerenti di
  registro, ``linked_people``) e restano deboli per omonimia;
* l'infrastruttura condivisa (Cloudflare, Google, registrar, hosting,
  provider email pubblici) non viene pivotata e non prova collegamenti;
* deduplica e anti-ciclo su chiave normalizzata; un fallimento di un
  target non blocca la cascata;
* il verdetto di rete distingue segnali forti condivisi da quelli
  deboli e non conclude un collegamento dalla sola co-presenza nel grafo.

Il motore non fa I/O proprio: scansione, persistenza e orologio sono
iniettati, cosi' i test girano senza rete con scanner finti.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import copy
import heapq
import threading
import re
import time
import unicodedata
from typing import Any, Callable, Mapping, Sequence

from ..analysis.correlation import (
    canonical_phone,
    find_correlations,
    is_generic_infra,
    is_generic_whois_email,
)
from ..analysis.social_match import handle_specificity
from ..domain.targets import (
    classify_target_details,
    is_iban_target,
    is_pt_nif_target,
    is_valid_cnpj,
)
from .follow_leads import PUBLIC_EMAIL_PROVIDERS, REVERSE_IP_SIGNAL_THRESHOLD

# Priorita' di coda: prima gli identificatori forti, le persone per ultime.
TYPE_PRIORITY = {
    "cnpj": 0,
    "nif_pt": 0,
    "piva": 0,
    "iban": 1,
    "email": 1,
    "phone": 1,
    "wallet_tron": 1,
    "wallet_blockchain": 1,
    "company_name": 2,
    "domain": 2,
    "username": 3,
    "person": 4,
}
CONFIDENCE_RANK = {"alta": 0, "media": 1, "bassa": 2}
# Tetti per tipo dentro una cascata: evitano che 40 sottodomini o 75 soci
# mangino tutto il budget prima degli identificatori forti.
# Tetti generosi: il vincolo vero e' max_targets/budget; chi resta fuori
# per tetto e' comunque elencato in skipped con motivo (mai nascosto).
DEFAULT_TYPE_CAPS = {
    "domain": 25,
    "company_name": 12,
    "person": 20,
    "username": 15,
    "email": 20,
    "phone": 20,
    "wallet_tron": 15,
    "wallet_blockchain": 15,
    "iban": 8,
}

INFRA_DOMAINS = frozenset(
    {
        "cloudflare.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "microsoft.com",
        "amazonaws.com",
        "azure.com",
        "namecheap.com",
        "godaddy.com",
        "ovh.com",
        "ovhcloud.com",
        "digitalocean.com",
        "wix.com",
        "squarespace.com",
        "fastly.com",
        "akamai.com",
        "wordpress.com",
        "shopify.com",
        "github.com",
        "facebook.com",
        "instagram.com",
        "twitter.com",
        "x.com",
        "youtube.com",
        "linkedin.com",
        "t.me",
        "telegram.org",
        "whatsapp.com",
        "example.com",
        "example.org",
        "example.net",
        "hostinger.com", "hostinger.co.uk", "web-hosting.com",
        "bluehost.com", "hostgator.com", "ionos.com", "ionos.it",
        "aruba.it", "register.it", "name.com", "porkbun.com",
        "cloudflare.net", "registrar-servers.com", "enom.com",
        "tucows.com", "gandi.net", "dynadot.com", "squarespace.domains",
        "squarespacedns.com", "sentry.io", "googleusercontent.com",
        "archive.org", "duckduckgo.com", "bing.com", "yahoo.com",
        "googledomains.com", "domains.google",
        "tiktok.com", "reddit.com", "pinterest.com", "discord.com",
        "twitch.tv", "spotify.com", "apple.com", "gravatar.com",
        "wordpress.org", "wixsite.com", "weebly.com", "blogspot.com",
        "github.io", "gitlab.com", "bitbucket.org", "sourceforge.net",
        "mailchimp.com", "sendgrid.net", "hubspot.com", "intercom.io",
        "crisp.chat", "zendesk.com", "freshdesk.com", "hotjar.com",
        "logrocket.com", "stripe.com", "paypal.com", "twilio.com",
        "gov.br", "jus.br", "linkedin.com", "wa.me", "whatsapp.net",
        "telegram.me", "example.com.br", "test.com", "localhost.com",
    }
)
_GENERIC_COMPANY_NAMES = frozenset({
    "home", "homepage", "welcome", "coming soon", "under construction",
    "login", "sign in", "official site", "official website", "website",
    "squarespace", "wordpress", "wix", "telegram", "instagram",
    "facebook", "youtube", "google", "bing", "duckduckgo", "example",
    "test", "domain", "parked domain", "domain for sale",
})
_GENERIC_COMPANY_MARKERS = (
    "coming soon", "under construction", "parked domain",
    "domain for sale", "this domain", "page not found", "404",
    "just another wordpress", "powered by squarespace",
)
GENERIC_USERNAMES = frozenset({
    "admin", "support", "info", "contact", "official", "home", "login",
    "share", "explore", "search", "settings", "profile", "user",
    "username", "example", "test", "channel", "group", "joinchat",
    "addstickers", "proxy", "socks", "iv", "bg", "setlanguage",
})
# Token che da soli non identificano una societa': settore, forma
# giuridica, indirizzo e parole comuni in IT/PT/EN/ES. Un match debole
# (ICIJ/GLEIF/dorking/...) che condivide con il contesto solo questi
# token e' un'omonimia probabile: es. da "QZX CLUB" non devono nascere
# "CLUB MORGAN ... BARBADOS" o "MED CLUB SWIEQI" (screenshot 0.18.7).
_GENERIC_NAME_TOKENS = frozenset({
    # settore / attivita' generica
    "CLUB", "CLUBE", "CLUBS", "LOTERIA", "LOTTERIA", "LOTTERY", "LOTTO",
    "BANK", "BANCO", "BANCA", "FINANCIAL", "FINANCEIRA", "FINANCEIRO",
    "FINANZIARIO", "FINANZIARIA", "SERVICES", "SERVICOS", "SERVIZI",
    "SERVICIO", "SERVICIOS", "MANAGEMENT", "GESTAO", "GESTIONE",
    "GESTION", "SPORT", "SPORTS", "ESPORTE", "ESPORTES", "GOLF",
    "WIND", "SURFING", "SURF", "MED", "MEDICAL", "HEALTH", "HOTEL",
    "RESORT", "RESTAURANT", "RESTAURANTE", "RISTORANTE", "BAR", "CAFE",
    "SHOP", "STORE", "MARKET", "TRADING", "TRADE", "COMERCIO",
    "COMMERCIO", "INDUSTRIA", "INDUSTRY", "TECHNOLOGY", "TECNOLOGIA",
    "DIGITAL", "ONLINE", "SOLUTIONS", "SOLUCOES", "CONSULTING",
    "CONSULTORIA", "PARTNERS", "PARTICIPACOES", "PARTICIPACIONES",
    "INVESTIMENTOS", "INVESTMENT", "INVESTMENTS", "CAPITAL", "HOLDING",
    "GROUP", "GRUPO", "GRUPPO", "GROUPE", "COMPANY", "EMPRESA",
    "IMPRESA", "SOCIEDADE", "SOCIETA", "INTERNATIONAL", "GLOBAL",
    "WORLD", "EUROPE", "EUROPA", "AMERICA", "OFFICIAL", "OFICIAL",
    "UFFICIALE", "HOME", "WELCOME", "NEW", "NOVA", "NOVO", "NUEVO",
    "THE", "AND", "DEL", "DELLA", "DI", "DA", "DO", "DAS", "DOS",
    "DE", "LA", "LE", "IL", "EL", "LOS", "LAS", "E", "Y",
    # suffissi dominio / schema URL: mai token distintivi
    "WWW", "COM", "NET", "ORG", "INFO", "IO", "CO", "HTTPS", "HTTP",
    # forme giuridiche
    "LTDA", "LDA", "SRL", "SPA", "SA", "SAS", "SNC", "BV", "NV",
    "LTD", "LLC", "INC", "CORP", "GMBH", "SARL", "SL", "SC", "SPE",
    "UNIPESSOAL", "EIRELI", "ME", "EPP", "PLC", "PTY", "KK", "AG",
    # indirizzo / luogo generico
    "ROAD", "STREET", "AVENUE", "AVENIDA", "RUA", "VIA", "PIAZZA",
    "CALLE", "CAMINO", "DRIVE", "LANE", "CHURCH", "BEACH", "PRAIA",
    "PLAYA", "SPIAGGIA", "NORTH", "SOUTH", "EAST", "WEST", "NORTE",
    "SUL", "LESTE", "OESTE", "CENTRO", "CENTER", "CENTRE", "CITY",
    "CIDADE", "CIUDAD", "TOWN", "VILLAGE", "ISLAND", "ILHA", "ISLA",
    "ISOLA", "BAY", "BAIA", "PORT", "PORTO", "PUERTO",
})
_COUNTRY_TOKENS = {
    "BR": {"BRASIL", "BRAZIL", "BR", "EXEMPLO", "FORTALEZA"},
    "PT": {"PORTUGAL", "PORTOGALLO", "PT", "LISBOA", "LISBON"},
    "IT": {"ITALIA", "ITALY", "IT"},
    "ES": {"ESPANA", "SPAIN", "SPAGNA", "ES", "ALICANTE"},
    "MT": {"MALTA", "MT", "SWIEQI", "VALLETTA"},
    "BB": {"BARBADOS", "BB"},
    "GB": {"UNITED", "KINGDOM", "ENGLAND", "LONDON", "GB", "UK"},
    "US": {"UNITED", "STATES", "USA", "AMERICA"},
    "DE": {"DEUTSCHLAND", "GERMANY", "GERMANIA", "DE"},
    "FR": {"FRANCE", "FRANCIA", "FR"},
    "CH": {"SWITZERLAND", "SVIZZERA", "SUISSE", "CH"},
}
_PHONE_COUNTRY = {
    "55": "BR", "351": "PT", "39": "IT", "34": "ES", "356": "MT",
    "1246": "BB", "44": "GB", "49": "DE", "33": "FR", "41": "CH",
}
_TLD_COUNTRY = {
    "br": "BR", "pt": "PT", "it": "IT", "es": "ES", "mt": "MT",
    "bb": "BB", "uk": "GB", "de": "DE", "fr": "FR", "ch": "CH",
}


def _name_tokens(value: Any) -> list[str]:
    text = unicodedata.normalize("NFKD", str(value or ""))
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    return re.findall(r"[A-Za-z0-9]+", text.upper())


def _distinctive_tokens(value: Any) -> set[str]:
    # Acronimi brevi (QZX, ABC, XYZ: <=4 lettere) NON sono distintivi da
    # soli: matchano omonimi ovunque (ICIJ "QZX Limited" ecc.). Serve il
    # nome completo o un token lungo (>=5) condiviso.
    return {
        token for token in _name_tokens(value)
        if len(token) >= 5 and not token.isdigit()
        and token not in _GENERIC_NAME_TOKENS
        and not any(token in names for names in _COUNTRY_TOKENS.values())
    }


def _tokens_match(left: str, right: str) -> bool:
    """Match esatto o composto: QZX/LOTERIA dentro QZXLOTERIA."""
    if left == right:
        return True
    short, long_ = sorted((left, right), key=len)
    return len(short) >= 5 and len(long_) >= 6 and short in long_


def _shared_tokens(candidate: set[str], context: set[str]) -> set[str]:
    return {
        token for token in candidate
        if any(_tokens_match(token, known) for known in context)
    }


def _countries_in(value: Any) -> set[str]:
    tokens = set(_name_tokens(value))
    return {
        code for code, names in _COUNTRY_TOKENS.items()
        if tokens & names
    }


_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else []


def is_infra_domain(domain: str) -> bool:
    """Dominio di infrastruttura condivisa: mai pivot, mai prova di legame."""

    from ..optional_libs import registrable_domain

    host = domain.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if host in INFRA_DOMAINS or host in PUBLIC_EMAIL_PROVIDERS:
        return True
    # tldextract (o euristica suffissi composti): anche
    # storage.googleapis.com / mail.google.co.uk sono infra.
    registrable = registrable_domain(host)
    if registrable in INFRA_DOMAINS or registrable in PUBLIC_EMAIL_PROVIDERS:
        return True
    return any(host.endswith("." + infra) for infra in INFRA_DOMAINS)


def entity_key(entity_type: str, value: str) -> str:
    """Chiave normalizzata per deduplica e anti-ciclo."""

    text = str(value).strip()
    if entity_type == "email":
        return "email:" + text.lower()
    if entity_type == "phone":
        return "phone:" + (canonical_phone(text) or re.sub(r"\D", "", text))
    if entity_type == "domain":
        host = text.lower().rstrip(".")
        return "domain:" + (host[4:] if host.startswith("www.") else host)
    if entity_type in {"cnpj", "nif_pt"}:
        return f"{entity_type}:" + re.sub(r"\D", "", text)
    if entity_type in {"piva", "iban"}:
        return f"{entity_type}:" + re.sub(r"\s+", "", text).upper()
    if entity_type in {"person", "company_name"}:
        return f"{entity_type}:" + re.sub(r"\s+", " ", text).upper()
    if entity_type == "username":
        return "username:" + text.lower().lstrip("@")
    if entity_type.startswith("wallet"):
        return "wallet:" + (text.lower() if text.startswith("0x") else text)
    return f"{entity_type}:{text.lower()}"


@dataclass
class PivotEntity:
    value: str
    type: str
    confidence: str  # alta | media | bassa
    strength: str  # forte | debole
    from_target: str
    source: str
    reason: str
    depth: int = 0
    # Sotto-priorita' a parita' di tipo/confidenza: amministratori (0)
    # prima dei soci generici (2), ragione sociale (0) prima del marchio.
    rank: int = 1
    # Antenati nella cascata (seed -> ... -> padre): contesto forte per
    # il relevance gating dei match deboli scoperti da questa entita'.
    context: tuple[str, ...] = ()
    # Pertinenza proposta dall'IA (0.18.12, opt-in): riordina solo
    # dentro la fascia deterministica, mai inclusione/verdetto.
    ai_relevance: int | None = None
    ai_rationale: str = ""
    ai_citations: tuple[str, ...] = ()

    @property
    def is_subdomain(self) -> bool:
        if self.type != "domain" or not self.from_target:
            return False
        host=self.value.lower().rstrip("."); parent=self.from_target.lower().rstrip(".")
        if parent.startswith("www."): parent=parent[4:]
        return host.endswith("."+parent) or (self.source in {"subdomains","domain_surface"} and host != parent and host.split(".")[-2:] == parent.split(".")[-2:])

    @property
    def key(self) -> str:
        return entity_key(self.type, self.value)

    @property
    def priority(self) -> tuple[int, int, int, int, int, int, int]:
        # Profondita' prima di tutto: i target forti/verificati di
        # depth 1 (username Telegram verificato incluso) si scansionano
        # prima dei rami deboli di depth 2, che altrimenti mangiavano
        # tutto il budget (v0.18.8: 20/25 nodi rumore, username mai).
        # Fasce deterministiche: profondita', forza, classe di
        # identificatore (forti 0, societa'/domini 1, username/persone
        # 2). Dentro la fascia l'IA (se attiva) riordina con la sua
        # pertinenza; senza IA il valore neutro 50 lascia l'ordine a
        # regole identico a prima (tipo, confidenza, rank).
        type_priority = TYPE_PRIORITY.get(self.type, 5)
        tier = 0 if type_priority <= 1 else (1 if type_priority == 2 else 2)
        ai_bucket = 50 if self.ai_relevance is None else 100 - self.ai_relevance
        return (
            self.depth,
            0 if self.strength == "forte" else 1,
            tier,
            ai_bucket,
            type_priority,
            CONFIDENCE_RANK.get(self.confidence, 3),
            self.rank,
        )

    def citation_refs(self) -> list[str]:
        """Riferimenti citabili dall'IA per questa entita' (esatti)."""
        refs = [
            f"{self.from_target} -> {self.value} ({self.source}): {self.reason}"
        ]
        refs.extend(f"contesto: {item}" for item in self.context)
        return refs

    def to_dict(self) -> dict[str, Any]:
        data = {
            "value": self.value,
            "type": self.type,
            "confidence": self.confidence,
            "strength": self.strength,
            "from_target": self.from_target,
            "source": self.source,
            "reason": self.reason,
            "depth": self.depth,
            "rank": self.rank,
            "context": list(self.context),
        }
        if self.ai_relevance is not None:
            data["ai_relevance"] = self.ai_relevance
            data["ai_rationale"] = self.ai_rationale
            data["ai_citations"] = list(self.ai_citations)
        return data


def _clean_domain(value: Any) -> str | None:
    host = str(value or "").strip().lower().rstrip(".")
    host = re.sub(r"^https?://", "", host).split("/", 1)[0].split(":", 1)[0]
    if host.startswith("www."):
        host = host[4:]
    return host if _DOMAIN_RE.match(host) else None


def _person_name_ok(name: str) -> bool:
    parts = name.split()
    return (
        2 <= len(parts) <= 5
        and not re.search(r"\d|@|/|ltda|s\.?r\.?l|unipessoal|lda\b", name, re.I)
        and all(re.match(r"^[\w'’-]+$", part, re.UNICODE) for part in parts)
    )


def extract_entities_detailed(
    data: Mapping[str, Any], target: str, target_type: str = "",
    context_targets: Sequence[str] = (),
) -> tuple[list[PivotEntity], list[dict[str, Any]]]:
    """Entita' pivotabili + candidati scartati con motivo (0.18.8).

    Relevance gating (0.18.8): candidati societa' da fonti deboli
    (ICIJ/GLEIF/EDGAR/regolatori/dorking/darkweb/tool esterni non alta)
    entrano in coda solo con token distintivo condiviso, oppure token
    generici + paese coerente, oppure dominio/identificatore collegato
    al contesto. Omonimie su soli token generici (CLUB, LOTERIA, GROUP)
    sono scartate con motivo. Registro/partner/linked restano esenti:
    fonte strutturata, societa' reali mai perse dal cancello.

    Estrazione completa dalle sezioni strutturate rilevanti del report:
    contatti sito/pagine, Hunter, theHarvester, social e social pivot,
    JS/link esterni, dorking, Telegram (handle + titolo marchio),
    registry_pivot/domain_pivot, registri (soci persone e persone
    giuridiche con CNPJ), contatti/crypto/societa' scoperti annidati,
    wallet (controparti e cluster), IBAN validati, domini esterni non
    infrastrutturali. Niente ``raw_sources``, segreti, HTML grezzo o
    sintesi AI: solo campi strutturati e identificatori validati nei
    testi brevi strutturati (titoli/snippet/descrizioni).

    Ogni candidato respinto (infrastruttura, example/sentry, generico,
    checksum non valido, target stesso) finisce in ``discarded`` con
    motivo: nessun cap o filtro nasconde in silenzio un possibile
    target. La coda decide poi con depth/max/budget/tetti, registrando
    ogni salto in ``skipped``.
    """

    found: dict[str, PivotEntity] = {}
    discarded: dict[tuple[str, str, str], dict[str, Any]] = {}
    root_type = target_type or classify_target_details(target)["type"]
    root_key = entity_key(root_type, target)
    # Il marchio e la persona con lo stesso nome sono lo stesso nodo di
    # cascata ai fini anti-ciclo quando il target e' gia' quel nome.
    root_keys = {root_key}
    if root_type in {"person", "company_name"}:
        root_keys.add(entity_key("person", target))
        root_keys.add(entity_key("company_name", target))

    # --- contesto di rilevanza per i match deboli (0.18.8) ---
    # Nomi/marchi gia' collegati al target da fonti strutturate, paese e
    # identificatori noti: un candidato debole (ICIJ/GLEIF/EDGAR/dorking)
    # entra in coda solo se condivide un token distintivo, oppure token
    # generici + paese coerente, oppure dominio/identificatore collegato.
    # Le societa' da registro/partner (fonte strutturata) non passano da
    # questo cancello: restano sempre pivotabili.
    context_names: list[str] = []
    # Antenati nella cascata: il marchio generico scoperto da un dominio
    # eredita dominio/paese/identificatori del seed come contesto forte.
    for ancestor in context_targets:
        context_names.append(re.sub(r"[^A-Za-z0-9]+", " ", str(ancestor)))
    if root_type in {"person", "company_name", "username"}:
        context_names.append(target)
    if root_type == "domain":
        context_names.append(re.sub(r"[^A-Za-z0-9]+", " ", target))
    if root_type == "email" and "@" in target:
        context_names.append(re.sub(r"[^A-Za-z0-9]+", " ", target))
    for key in ("company_name", "name"):
        if data.get(key):
            context_names.append(str(data[key]))
    for section_name in ("company_registry", "portugal_registry"):
        registry = _mapping(data.get(section_name))
        for key in ("razao_social", "nome_fantasia", "name", "denominacao",
                    "company_name", "trade_name"):
            if registry.get(key):
                context_names.append(str(registry[key]))
    discovered_ctx = _mapping(data.get("discovered_company_analysis"))
    for kind in ("cnpj", "piva"):
        for info in _mapping(discovered_ctx.get(kind)).values():
            registry = _mapping(_mapping(info).get("registry"))
            for key in ("razao_social", "nome_fantasia", "name"):
                if registry.get(key):
                    context_names.append(str(registry[key]))
    if _mapping(data.get("hunter")).get("organization"):
        context_names.append(str(_mapping(data["hunter"])["organization"]))
    telegram_ctx = _mapping(data.get("telegram"))
    direct_ctx = _mapping(telegram_ctx.get("direct_handle_check"))
    if direct_ctx.get("channel_title"):
        context_names.append(str(direct_ctx["channel_title"]))
    for section_name in ("http_fingerprint", "additional_pages",
                         "archived_homepage", "web_fingerprint"):
        section = _mapping(data.get(section_name))
        for key in ("title", "page_title", "site_name", "brand",
                    "og_site_name"):
            if section.get(key):
                context_names.append(str(section[key]))
    if _mapping(data.get("domain_pivot")).get("declares_company"):
        context_names.append(
            str(_mapping(data["domain_pivot"])["declares_company"]))
    for item in _values(data.get("linked_companies")):
        if isinstance(item, Mapping) and item.get("name"):
            context_names.append(str(item["name"]))
        elif isinstance(item, str):
            context_names.append(item)

    context_distinctive: set[str] = set()
    context_generic: set[str] = set()
    for name in context_names:
        context_distinctive |= _distinctive_tokens(name)
        context_generic |= {
            token for token in _name_tokens(name)
            if token in _GENERIC_NAME_TOKENS
            and token not in {"WWW", "COM", "NET", "ORG", "INFO", "IO",
                              "CO", "HTTPS", "HTTP"}
        }
    if root_type == "domain":
        # Etichette dominio: qzxloteria / loteria-sintetica sono contesto.
        for label in target.lower().split("."):
            context_distinctive |= _distinctive_tokens(label)

    context_countries: set[str] = set()
    if root_type == "cnpj":
        context_countries.add("BR")
    elif root_type == "nif_pt":
        context_countries.add("PT")
    elif root_type == "piva" and len(target) >= 2:
        context_countries |= _countries_in(target[:2])
    elif root_type == "phone":
        digits = re.sub(r"\D", "", target)
        for prefix, code in _PHONE_COUNTRY.items():
            if digits.startswith(prefix):
                context_countries.add(code)
                break
    host_for_tld = target.rsplit("@", 1)[-1] if "@" in target else target
    if "." in host_for_tld:
        tld = host_for_tld.rstrip(".").rsplit(".", 1)[-1].lower()
        if tld in _TLD_COUNTRY:
            context_countries.add(_TLD_COUNTRY[tld])
    for section_name in ("company_registry", "portugal_registry"):
        registry = _mapping(data.get(section_name))
        for key in ("country", "pais", "uf", "estado", "municipio",
                    "endereco", "address", "sede"):
            if registry.get(key):
                context_countries |= _countries_in(registry[key])
        if registry.get("cnpj"):
            context_countries.add("BR")
    for ancestor in context_targets:
        ancestor_text = str(ancestor).strip()
        ancestor_type = classify_target_details(ancestor_text)["type"]
        if ancestor_type == "cnpj":
            context_countries.add("BR")
        elif ancestor_type == "nif_pt":
            context_countries.add("PT")
        host = ancestor_text.rsplit("@", 1)[-1]
        if "." in host:
            tld = host.rstrip(".").rsplit(".", 1)[-1].lower()
            if tld in _TLD_COUNTRY:
                context_countries.add(_TLD_COUNTRY[tld])

    context_identifiers: set[str] = set()
    for ancestor in context_targets:
        value = str(ancestor).strip().lower()
        if value:
            context_identifiers.add(value)
            context_identifiers.add(re.sub(r"\D", "", value))
    raw_target = str(target).strip().lower()
    if raw_target:
        context_identifiers.add(raw_target)
        context_identifiers.add(re.sub(r"\D", "", raw_target))
    for section_name in ("company_registry", "portugal_registry"):
        registry = _mapping(data.get(section_name))
        for key in ("cnpj", "email", "telefone", "ddd_telefone_1",
                    "phone", "website", "domain"):
            if registry.get(key):
                value = str(registry[key]).strip().lower()
                context_identifiers.add(value)
                context_identifiers.add(re.sub(r"\D", "", value))
    context_identifiers.discard("")

    # --- gate domini "menzione" (0.18.9) ---
    # Dorking review/mention, JS esterni, link esterni, URL storici e
    # urlscan citano domini di terzi (ScamAdviser, fb.me, w3.org, CDN):
    # citarli non li rende target. Un dominio da queste fonti entra in
    # coda solo se stesso registrable del target, sottodominio, label
    # con token brand distintivo (>=5) o ID analytics condiviso.
    from ..optional_libs import registrable_domain as _registrable
    _target_host = target.rsplit("@", 1)[-1].lower() if root_type in {"domain", "email"} else ""
    _target_registrable = _registrable(_target_host) if _target_host else ""
    _analytics_ids: set[str] = set()
    for _sec in ("exposures", "http_fingerprint", "web_fingerprint"):
        for _vals in _mapping(_mapping(data.get(_sec)).get("analytics_ids")).values():
            for _v in _values(_vals):
                if str(_v).strip():
                    _analytics_ids.add(str(_v).strip().lower())
    _MENTION_SOURCES = frozenset({
        "dorking", "darkweb", "js_analysis", "historical_urls",
        "urlscan_search", "domain_urlscan_search", "otx", "domain_otx",
        "virustotal", "domain_virustotal", "media_analysis",
        "username_footprint", "http_fingerprint", "additional_pages",
        "archived_homepage", "web_fingerprint", "theharvester",
    })

    def _domain_pertinent(domain: str, source: str, url_text: str = "") -> tuple[bool, str]:
        if source not in _MENTION_SOURCES:
            return True, ""
        if _target_registrable and _registrable(domain) == _target_registrable:
            return True, ""
        label_tokens = set(_name_tokens(domain.replace("-", " ")))
        if _shared_tokens(label_tokens, context_distinctive):
            return True, ""
        lowered_url = (url_text or domain).lower()
        if any(aid in lowered_url for aid in _analytics_ids):
            return True, ""
        return False, (
            f"dominio citato in {source} (menzione/review/risorsa esterna), "
            "non stesso registrable ne' brand ne' analytics condiviso: "
            "non e' un target collegato"
        )

    def relevance(candidate: str, record_text: str = "",
                  record: Mapping[str, Any] | None = None,
                  source: str = "") -> tuple[bool, str]:
        """Cancello anti-omonimia per candidati da fonti deboli."""
        record = record or {}
        combined = f"{candidate} {record_text}"
        candidate_tokens = _name_tokens(candidate)
        combined_tokens = set(_name_tokens(combined))
        exact = any(
            candidate_tokens
            and [t for t in candidate_tokens
                 if t not in _GENERIC_NAME_TOKENS or t in context_generic]
            == [t for t in _name_tokens(name)
                if t not in _GENERIC_NAME_TOKENS or t in context_generic]
            and set(candidate_tokens) & context_distinctive
            for name in context_names
        ) or any(
            candidate_tokens == _name_tokens(name) for name in context_names
        )
        shared_distinctive = _shared_tokens(
            _distinctive_tokens(combined), context_distinctive)
        shared_generic = combined_tokens & context_generic
        candidate_countries = _countries_in(combined)
        for key in ("country", "country_code", "jurisdiction", "address",
                    "registered_address", "description"):
            if record.get(key):
                candidate_countries |= _countries_in(record[key])
        country_match = bool(candidate_countries & context_countries)
        country_mismatch = bool(
            candidate_countries and context_countries
            and not country_match)
        lowered = combined.lower()
        digits = re.sub(r"\D", "", combined)
        identifier_link = any(
            ident and len(ident) >= 6
            and (ident in lowered or (ident.isdigit() and ident in digits))
            for ident in context_identifiers
        )
        # Dominio nel record che contiene un token distintivo noto, o
        # identificatore valido + generici condivisi + paese coerente.
        domain_link = False
        for key in ("domain", "website", "url", "site", "homepage"):
            value = str(record.get(key) or "").lower()
            if value and _shared_tokens(
                    _distinctive_tokens(value), context_distinctive):
                domain_link = True
        has_valid_id = bool(
            re.search(r"\b\d{14}\b|\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}",
                      combined)
            or record.get("cnpj") or record.get("lei")
            or record.get("vat") or record.get("nif")
        )
        score = record.get("score")
        strong_score = (
            isinstance(score, (int, float)) and float(score) >= 90
            and bool(record.get("match", True))
        )
        if shared_distinctive or identifier_link or domain_link:
            return True, ""
        if exact and (strong_score or source in {
                "sanctions_screening", "regulators"}):
            return True, ""
        if shared_generic and country_match and not country_mismatch:
            return True, ""
        if shared_generic and country_match and has_valid_id:
            return True, ""
        shared = ", ".join(sorted(shared_generic)) or "nessuno"
        reason = (
            "omonimia debole scartata: condivide solo token generici "
            f"({shared}) con il contesto {target}, senza token "
            "distintivo, dominio o identificatore collegato"
        )
        if country_mismatch:
            reason += (
                f"; paese candidato {','.join(sorted(candidate_countries))} "
                f"diverso dal contesto {','.join(sorted(context_countries))}"
            )
        elif not country_match:
            reason += " e senza paese coerente"
        return False, reason

    def weak_item_relevant(text: str, url: str = "") -> tuple[bool, str]:
        """Rilevanza di un risultato dorking/darkweb/Telegram-search."""
        combined = f"{text} {url}"
        lowered = combined.lower()
        digits = re.sub(r"\D", "", combined)
        if any(
            ident and len(ident) >= 6
            and (ident in lowered or (ident.isdigit() and ident in digits))
            for ident in context_identifiers
        ):
            return True, ""
        # Nome societa' Brasile -> CNPJ: snippet con CNPJ valido e
        # marchio composto nel dominio contesto (qzxloteria = QZX +
        # LOTERIA) o token del nome completo: rilevante, l'identifi-
        # catore entra in coda anche se l'acronimo da solo e' debole.
        _cnpjs = re.findall(r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\b\d{14}\b", combined)
        if any(is_valid_cnpj(re.sub(r"\D", "", c)) for c in _cnpjs):
            _text_tokens = _name_tokens(combined)
            _joined = "".join(_text_tokens)
            if any(tok in _joined for tok in context_distinctive if len(tok) >= 6):
                return True, ""
            _name_tokens_ctx = {
                t for name in context_names for t in _name_tokens(name)
                if t not in _GENERIC_NAME_TOKENS}
            if len(_name_tokens_ctx & set(_text_tokens)) >= 1 and \
                    len(set(_text_tokens) & _GENERIC_NAME_TOKENS) >= 1:
                return True, ""
        if root_type == "person":
            name_tokens = {
                token for token in _name_tokens(target) if len(token) >= 3
            }
            present = _shared_tokens(
                set(_name_tokens(combined)), name_tokens)
            if len(present) >= 2:
                return True, ""
            return False, (
                "omonimia debole scartata: risultato con meno di due "
                f"token del nominativo {target}, senza identificatore "
                "collegato")
        return relevance(text, url)

    def discard(value: Any, entity_type: str, source: str, reason: str) -> None:
        text = str(value or "").strip()
        if not text:
            return
        key = (entity_type, entity_key(entity_type, text), reason)
        if key not in discarded:
            discarded[key] = {
                "value": text,
                "type": entity_type,
                "from_target": target,
                "source": source,
                "discard_reason": reason,
                "skip_reason": reason,
            }

    def add(
        value: Any,
        entity_type: str,
        confidence: str,
        source: str,
        reason: str,
        rank: int = 1,
    ) -> None:
        text = str(value or "").strip()
        if not text:
            return
        entity = PivotEntity(
            value=text,
            type=entity_type,
            confidence=confidence,
            strength=(
                "forte"
                if entity_type == "username" and confidence in {"alta", "media"}
                and source in {"telegram", "social_profiles_found",
                               "social_profile_pivot", "registry_pivot"}
                else "debole"
                if entity_type in {"person", "username", "company_name"}
                or confidence == "bassa"
                else "forte"
            ),
            from_target=target,
            source=source,
            reason=reason,
            rank=rank,
        )
        if entity.key in root_keys:
            discard(text, entity_type, source,
                    "target stesso o variante gia' scansionata (anti-ciclo)")
            return
        previous = found.get(entity.key)
        if previous is None or entity.priority < previous.priority:
            found[entity.key] = entity

    def add_email(value: Any, source: str, reason: str, confidence: str = "alta") -> None:
        email = str(value or "").strip().lower().strip(".,;<>\"'")
        if not _EMAIL_RE.match(email):
            if "@" in email:
                discard(email, "email", source, "email malformata o mascherata")
            return
        local, _, domain_part = email.partition("@")
        if local in {"example", "test", "user", "nome", "name", "email"} or \
                domain_part.split(".")[0] in {"example", "test", "domain", "dominio"}:
            discard(email, "email", source, "email segnaposto/example, non un contatto reale")
            return
        if is_generic_whois_email(email):
            discard(email, "email", source, "email generica registrar/privacy WHOIS")
            return
        if is_infra_domain(domain_part) and domain_part not in PUBLIC_EMAIL_PROVIDERS:
            discard(email, "email", source,
                    f"casella di infrastruttura condivisa ({domain_part}), non del target")
            return
        if local in {
            "abuse", "abuse-tracker", "abuse-contact", "hostmaster",
            "postmaster", "webmaster", "noc", "security", "registrar",
            "domain-abuse", "abuse-report",
        } and source in {"whois", "domain_whois", "registry_pivot", "dns"}:
            discard(email, "email", source, "casella tecnica registrar/hosting")
            return
        # Email su provider gratuito (gmail/yahoo/...): l'indirizzo e' un
        # target vero, il dominio del provider no (scartato con motivo).
        add(email, "email", confidence, source, reason)
        domain = _clean_domain(domain_part)
        if domain:
            if is_infra_domain(domain):
                discard(domain, "domain", source,
                        "dominio provider/infrastruttura dell'email, non pivotabile")
            else:
                add(domain, "domain", "media", source,
                    f"dominio dell'email {email} trovata in {target}", rank=2)

    def add_phone(value: Any, source: str, reason: str, confidence: str = "alta") -> None:
        canonical = canonical_phone(value)
        if canonical:
            add("+" + canonical, "phone", confidence, source, reason)
        elif str(value or "").strip():
            discard(value, "phone", source,
                    "telefono non canonico/segnaposto, non pivotabile")

    def add_company_id(value: Any, kind: str, source: str,
                       confidence: str = "alta") -> None:
        text = str(value or "").strip()
        if not text:
            return
        if "*" in text:
            discard(text, kind, source, "identificativo mascherato nel registro")
            return
        if kind == "cnpj":
            digits = re.sub(r"\D", "", text)
            if is_valid_cnpj(digits):
                add(digits, "cnpj", confidence, source,
                    f"CNPJ dichiarato/trovato in {target}")
            elif len(digits) >= 11:
                discard(text, "cnpj", source, "CNPJ con checksum non valido")
        elif kind in {"piva", "nif_pt", "vat"}:
            cleaned = re.sub(r"\s+", "", text).upper()
            if cleaned.startswith("PT") and is_pt_nif_target(cleaned[2:]):
                add(cleaned[2:], "nif_pt", confidence, source,
                    f"NIF PT dichiarato in {target}")
            elif kind == "nif_pt" and is_pt_nif_target(cleaned):
                add(cleaned, "nif_pt", confidence, source,
                    f"NIF PT dichiarato in {target}")
            elif re.fullmatch(r"[A-Z]{2}\d{8,12}", cleaned):
                add(cleaned, "piva", confidence, source,
                    f"Partita IVA dichiarata in {target}")
            elif len(cleaned) >= 8:
                discard(text, "piva", source, "Partita IVA/NIF non valido")

    def add_iban(value: Any, source: str, confidence: str = "alta") -> None:
        text = re.sub(r"\s+", "", str(value or "")).upper()
        if not text:
            return
        if is_iban_target(text):
            add(text, "iban", confidence, source,
                f"IBAN valido (mod-97) trovato in {target}")
        elif re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", text):
            discard(text, "iban", source, "IBAN con checksum mod-97 non valido")

    def add_wallet(value: Any, source: str, confidence: str = "alta",
                   reason: str | None = None, rank: int = 1) -> None:
        text = str(value or "").strip()
        if not text:
            return
        if re.fullmatch(r"0x0{40}", text) or text.lower() in {
            "0x0000000000000000000000000000000000000000",
        }:
            discard(text, "wallet_blockchain", source, "wallet segnaposto (zero address)")
            return
        from ..analysis.addresses import classify_address
        family = classify_address(text)
        if family == "tron":
            add(text, "wallet_tron", confidence, source,
                reason or f"wallet TRON trovato in {target}", rank=rank)
        elif family in {"evm", "btc", "ltc", "doge", "sol", "xrp", "xlm"}:
            add(text, "wallet_blockchain", confidence, source,
                reason or f"wallet crypto ({family}) trovato in {target}", rank=rank)
        elif re.fullmatch(r"(0x[0-9a-fA-F]{20,}|T[1-9A-HJ-NP-Za-km-z]{20,}|bc1[0-9a-z]{20,}|r[1-9A-HJ-NP-Za-km-z]{24,34}|G[A-Z2-7]{55})", text):
            discard(text, "wallet_blockchain", source,
                    "indirizzo wallet malformato/checksum non valido")

    def add_person(value: Any, source: str, reason: str, rank: int = 1,
                   confidence: str = "media") -> None:
        name = re.sub(r"\s+", " ", str(value or "").strip())
        if not name:
            return
        if _person_name_ok(name):
            add(name, "person", confidence, source, reason, rank=rank)
        elif len(name.split()) >= 2:
            discard(name, "person", source,
                    "nome non pivotabile come persona (forma societaria o formato)")

    def add_company_name(value: Any, source: str, reason: str,
                         confidence: str = "media", rank: int = 1,
                         weak: bool = False, record_text: str = "",
                         record: Mapping[str, Any] | None = None) -> None:
        name = re.sub(r"\s+", " ", str(value or "").strip()).strip(".,;|")
        if not name:
            return
        # Titoli con separatori: il marchio e' il primo segmento utile.
        for sep in (" | ", " – ", " — ", " - ", " :: "):
            if sep in name:
                head = name.split(sep, 1)[0].strip()
                if len(head.split()) >= 1 and len(head) >= 3:
                    name = head
                break
        lowered = name.lower()
        if lowered in _GENERIC_COMPANY_NAMES or any(
            marker in lowered for marker in _GENERIC_COMPANY_MARKERS
        ):
            discard(name, "company_name", source,
                    "titolo generico/segnaposto, non un marchio")
            return
        if "@" in name or "://" in name or re.fullmatch(r"[\w.-]+\.[a-z]{2,}", lowered):
            discard(name, "company_name", source,
                    "valore e' un dominio/URL, non un nome societa'")
            return
        words = name.split()
        if not 1 <= len(words) <= 10 or not re.search(r"[A-Za-zÀ-ÿ]{2,}", name):
            discard(name, "company_name", source, "nome societa'/marchio non plausibile")
            return
        if is_infra_domain(lowered.replace(" ", "") + ".com") and len(words) == 1:
            discard(name, "company_name", source, "marchio di infrastruttura condivisa")
            return
        if weak:
            ok, why = relevance(name, record_text, record, source)
            if not ok:
                discard(name, "company_name", source, why)
                return
        add(name, "company_name", confidence, source, reason, rank=rank)

    def add_username(value: Any, source: str, reason: str,
                     confidence: str = "media") -> None:
        text = str(value or "").strip().lstrip("@").strip("/")
        if not text:
            return
        specificity = handle_specificity(text)
        official_source = source in {
            "telegram", "social_profiles_found", "social_profile_pivot",
            "registry_pivot",
        }
        if not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{1,63}", text
        ) or ".." in text or text.endswith((".", "-", "_")):
            discard(text, "username", source, "handle malformato")
        elif text.lower() in GENERIC_USERNAMES or specificity["generic"]:
            if official_source:
                # Link ufficiale: il profilo e' collegato al sito, ma
                # cercare lo stesso handle generico ovunque produce
                # soprattutto omonimi: confidenza bassa dichiarata.
                add(text, "username", "bassa", source,
                    reason + "; handle generico, omonimia probabile altrove",
                    rank=3)
            else:
                discard(
                    text, "username", source,
                    "handle generico da fonte debole: collisioni/omonimia "
                    "probabili, non un pivot affidabile",
                )
        else:
            if float(specificity["score"]) < 0.48 and confidence == "media":
                confidence = "bassa"
                reason += "; handle corto/poco distintivo, omonimia possibile"
            add(text, "username", confidence, source, reason, rank=3)

    def add_domain(value: Any, source: str, reason: str,
                   confidence: str = "media", rank: int = 2) -> None:
        domain = _clean_domain(value)
        if not domain:
            text = str(value or "").strip()
            # Solo candidati dominio veri finiscono tra gli scartati:
            # IP, etichette fonte e testi liberi non sono target mancati.
            if text and "." in text and " " not in text and \
                    not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", text):
                discard(text, "domain", source, "dominio malformato")
            return
        labels = domain.split(".")
        if labels[0] in {"example", "test", "localhost"} or \
                any(label in {"example", "invalid", "localhost"} for label in labels):
            discard(domain, "domain", source, "dominio example/segnaposto")
            return
        if is_infra_domain(domain):
            discard(domain, "domain", source,
                    "infrastruttura condivisa (hosting/CDN/social/provider), "
                    "non prova di legame")
            return
        pertinent, why = _domain_pertinent(domain, source)
        if not pertinent:
            discard(domain, "domain", source, why)
            return
        add(domain, "domain", confidence, source, reason, rank=rank)

    def add_url(value: Any, source: str, reason: str,
                confidence: str = "bassa") -> None:
        """URL strutturato: dominio + handle/telefono/email nel percorso."""
        text = str(value or "").strip()
        if not text:
            return
        if text.lower().startswith("mailto:"):
            add_email(text[7:].split("?", 1)[0], source, reason, confidence)
            return
        match = re.search(r"https?://[^\s\"'<>]+", text)
        url = match.group(0) if match else text
        host_match = re.match(r"(?:https?://)?([^/\s:?#]+)", url)
        if not host_match:
            return
        host = host_match.group(1).lower()
        path = url[host_match.end():].strip("/")
        first = path.split("/", 1)[0] if path else ""
        registrable = host[4:] if host.startswith("www.") else host
        if registrable in {"t.me", "telegram.me", "telegram.org"} and first:
            add_username(first, source,
                         f"handle Telegram linkato da {target}", "media")
            discard(host, "domain", source, "piattaforma Telegram, non un target")
            return
        if registrable in {"wa.me", "api.whatsapp.com"}:
            phone = re.sub(r"\D", "", first)
            if phone:
                add_phone("+" + phone, source,
                          f"telefono WhatsApp linkato da {target}", "media")
            discard(host, "domain", source, "piattaforma WhatsApp, non un target")
            return
        if is_infra_domain(host):
            # Profilo social ufficiale: l'handle e' il target, non il dominio.
            if first and registrable.split(".")[0] in {
                "instagram", "facebook", "twitter", "x", "linkedin",
                "tiktok", "youtube", "github", "reddit", "twitch",
            } and first.lower() not in GENERIC_USERNAMES:
                add_username(first, source,
                             f"handle {registrable.split('.')[0]} linkato da {target}",
                             "media")
            discard(host, "domain", source,
                    "infrastruttura/piattaforma condivisa, non prova di legame")
            return
        pertinent, why = _domain_pertinent(host, source, url)
        if not pertinent:
            discard(host, "domain", source, why)
            return
        add_domain(host, source, reason, confidence)

    def extract_from_text(text: Any, source: str, confidence: str = "media", identifiers_only: bool = False) -> None:
        """Identificatori validati in testi brevi strutturati (snippet/titoli)."""
        value = str(text or "")
        if not value or len(value) > 4000:
            value = value[:4000]
        for email in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", value):
            add_email(email, source, f"email citata in {source} per {target}", confidence)
        for cnpj in re.findall(r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\b\d{14}\b", value):
            add_company_id(cnpj, "cnpj", source, confidence)
        for iban in re.findall(
            r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b", value
        ):
            add_iban(iban, source, confidence)
        from ..analysis.addresses import find_addresses
        for hit in find_addresses(value, source):
            add_wallet(hit.address, source, confidence)
        for phone in re.findall(r"\+\d[\d\s().-]{7,}\d|\(\d{2}\)\s?\d{4,5}-\d{4}", value):
            add_phone(phone, source, f"telefono citato in {source} per {target}", confidence)
        if identifiers_only:
            # Dorking/darkweb: solo identificatori forti citati (CNPJ,
            # email, wallet, IBAN, telefono); handle e domini citati
            # sono menzioni, non target.
            return
        for handle in re.findall(r"(?<![\w.])@([A-Za-z0-9_]{3,32})\b", value):
            add_username(handle, source,
                         f"handle citato in {source} per {target}; collegamento debole",
                         "bassa")
        for url in re.findall(r"https?://[^\s\"'<>]+", value):
            add_url(url, source, f"dominio linkato in {source} per {target}", "bassa")

    def role_rank(role: str, former: bool = False) -> int:
        from ..analysis.company_people import classify_company_role

        category = classify_company_role(role)
        base = {
            "socio_amministratore": 0,
            "amministratore": 0,
            "rappresentante_legale": 1,
            "socio": 2,
            "collegato": 1,
        }.get(category, 1)
        # Ex soggetti restano in cascata, dopo i presenti nel registro.
        return base + (3 if former else 0)

    def registry_entities(registry: Mapping[str, Any], source: str) -> None:
        if not registry or registry.get("found") is False:
            return
        if registry.get("cnpj"):
            add_company_id(registry["cnpj"], "cnpj", source)
        for key in ("nif", "nipc", "vat", "piva"):
            if registry.get(key):
                add_company_id(registry[key], "piva", source)
        # Ragione sociale / nome commerciale: scansionabili come nome
        # societa' (dorking puo' trovare domini/CNPJ collegati).
        for key, label in (
            ("razao_social", "ragione sociale di registro"),
            ("name", "nome societa' di registro"),
            ("denominacao", "denominazione di registro"),
            ("company_name", "nome societa' di registro"),
            ("nome_fantasia", "nome commerciale di registro"),
            ("trade_name", "nome commerciale di registro"),
        ):
            if registry.get(key):
                add_company_name(
                    registry[key], source,
                    f"{label} collegata a {target}; omonimia marchi possibile",
                    "media", rank=0,
                )
        for key, value in registry.items():
            lowered = str(key).lower()
            if "telefone" in lowered or lowered in {"phone", "tel", "telefone"}:
                for item in _values(value) or [value]:
                    if isinstance(item, (str, int)):
                        add_phone(item, source,
                                  f"telefono registrato della societa' in {target}")
            elif "email" in lowered or lowered == "correio":
                for item in _values(value) or [value]:
                    if isinstance(item, str):
                        add_email(item, source,
                                  f"email registrata della societa' in {target}")
            elif lowered in {"website", "homepage", "url", "domain", "site", "dominio"}:
                for item in _values(value) or [value]:
                    if isinstance(item, str):
                        add_url(item, source,
                                f"sito dichiarato nel registro di {target}", "media")
            elif lowered == "iban":
                add_iban(value, source)
        for field_name in ("company_people", "qsa", "socios", "sócios",
                           "managers", "administrators", "gerentes",
                           "partners", "directors", "officers"):
            for item in _values(registry.get(field_name)):
                if isinstance(item, Mapping):
                    name = (item.get("nome") or item.get("nome_socio")
                            or item.get("name"))
                    role = str(item.get("qualificacao")
                               or item.get("qualificacao_socio")
                               or item.get("role") or item.get("role_label")
                               or item.get("relation") or field_name)
                    former = bool(
                        item.get("former")
                        or item.get("status") == "cessato_dichiarato"
                        or item.get("left_on") or item.get("resigned_on")
                        or item.get("data_saida")
                    )
                    socio_cnpj = (item.get("cnpj") or item.get("cnpj_socio")
                                  or item.get("cnpj_cpf_do_socio"))
                    if socio_cnpj:
                        add_company_id(socio_cnpj, "cnpj", source)
                    for key in ("email", "telefone", "phone"):
                        if item.get(key):
                            if key == "email":
                                add_email(item[key], source,
                                          f"email di socio/amministratore di {target}")
                            else:
                                add_phone(item[key], source,
                                          f"telefono di socio/amministratore di {target}")
                    # Socio persona giuridica: nome societa', non persona.
                    if socio_cnpj and len(re.sub(r"\D", "", str(socio_cnpj))) == 14:
                        if name:
                            add_company_name(
                                name, source,
                                f"socio persona giuridica ({role}) di {target}",
                                "media", rank=0,
                            )
                    else:
                        add_person(
                            name, source,
                            f"{'ex ' if former else ''}socio/amministratore di registro "
                            f"({role}) collegato a {target}; "
                            "nome da verificare, omonimia possibile",
                            rank=role_rank(role, former),
                        )
                    rep_name = (
                        item.get("nome_representante_legal")
                        or item.get("representative_name")
                    )
                    if rep_name and str(rep_name).casefold() != str(name or "").casefold():
                        add_person(
                            rep_name, source,
                            "rappresentante legale di socio/societa' "
                            f"collegato a {target}; nome da verificare, "
                            "omonimia possibile",
                            rank=role_rank("representante legal"),
                        )
                    continue
                else:
                    name, role = item, field_name
                add_person(
                    name, source,
                    f"socio/amministratore di registro ({role}) collegato a {target}; "
                    "nome da verificare, omonimia possibile",
                    rank=role_rank(role),
                )

    # --- sezioni sito: contatti, societa', crypto, social, link esterni ---
    for section_name in ("http_fingerprint", "additional_pages",
                         "archived_homepage", "web_fingerprint"):
        section = _mapping(data.get(section_name))
        if not section:
            continue
        for email in _values(section.get("emails_found")):
            add_email(email, section_name, f"email di contatto trovata sul sito {target}")
        for phone in _values(section.get("phones_found")):
            add_phone(phone, section_name, f"telefono di contatto trovato sul sito {target}")
        ids = _mapping(section.get("company_ids_found"))
        for kind in ("cnpj", "piva"):
            for value in _values(ids.get(kind)):
                add_company_id(value, kind, section_name)
        for key in ("ibans_found", "iban", "ibans"):
            for value in _values(section.get(key)) or (
                [section[key]] if section.get(key) else []
            ):
                add_iban(value, section_name)
        for crypto_key in ("crypto_addresses_found", "crypto_found"):
            for addresses in _mapping(section.get(crypto_key)).values():
                for address in _values(addresses):
                    add_wallet(address, section_name)
        for platform, handles in _mapping(section.get("social_links_found")).items():
            for handle in _values(handles):
                text = str(handle)
                if "://" in text or "/" in text:
                    add_url(text, section_name,
                            f"profilo {platform} linkato da {target}", "media")
                else:
                    add_username(text, section_name,
                                 f"handle {platform} ufficiale linkato da {target}",
                                 "media")
        for key in ("external_links", "external_urls", "links_found", "links"):
            for url in _values(section.get(key)):
                add_url(url, section_name,
                        f"dominio esterno linkato dal sito {target}", "bassa")
        for key in ("pages_found", "image_urls_found", "pdf_urls_found",
                    "legal_links_found"):
            for url in _values(section.get(key)):
                if isinstance(url, str):
                    add_url(url, section_name,
                            f"risorsa linkata dal sito {target}", "bassa")
        for key in ("title", "page_title", "site_name", "brand", "og_site_name"):
            if section.get(key):
                add_company_name(section[key], section_name,
                                 f"titolo/marchio del sito {target}", "media", rank=1)
        if section.get("final_url"):
            add_url(section["final_url"], section_name,
                    f"URL finale di {target}", "media")

    # --- Hunter / theHarvester ---
    hunter = _mapping(data.get("hunter"))
    if hunter:
        if hunter.get("organization"):
            add_company_name(hunter["organization"], "hunter",
                             f"organizzazione Hunter per {target}", "media", rank=0)
        if hunter.get("domain"):
            add_domain(hunter["domain"], "hunter",
                       f"dominio Hunter di {target}", "media")
        for item in _values(hunter.get("emails")):
            if isinstance(item, Mapping):
                add_email(item.get("value") or item.get("email"), "hunter",
                          f"email pubblica Hunter per {target}", "media")
                full = " ".join(str(item.get(k) or "") for k in
                                ("first_name", "last_name")).strip()
                if full:
                    add_person(full, "hunter",
                               f"persona associata a email Hunter di {target} "
                               f"({item.get('position') or 'ruolo n/d'}); omonimia possibile",
                               rank=1, confidence="bassa")
                if item.get("phone_number") or item.get("phone"):
                    add_phone(item.get("phone_number") or item.get("phone"),
                              "hunter", f"telefono Hunter per {target}", "media")
            else:
                add_email(item, "hunter", f"email pubblica Hunter per {target}", "media")
    harvester = _mapping(data.get("theharvester"))
    if harvester:
        for email in _values(harvester.get("emails")):
            add_email(email, "theharvester",
                      f"email theHarvester per {target}", "media")
        for host in _values(harvester.get("hosts")):
            add_domain(host, "theharvester",
                       f"host theHarvester per {target}", "media")

    # --- societa' scoperte dal sito, con registro gia' interrogato ---
    discovered = _mapping(data.get("discovered_company_analysis"))
    for kind in ("cnpj", "piva"):
        for number, info in _mapping(discovered.get(kind)).items():
            add_company_id(number, kind, "discovered_company_analysis")
            registry_entities(_mapping(_mapping(info).get("registry")),
                              "discovered_company_analysis")

    # --- ponte nome/marchio -> registro Brasile (v0.18.10) ---
    # Solo CNPJ accettati con match forte dalla fonte entrano in
    # cascata (scheda completa: soci/telefono); candidati deboli o
    # ambigui restano scartati con motivo, mai scansionati a caso.
    brazil = _mapping(data.get("brazil_name_search"))
    for cand in _values(brazil.get("candidates")):
        if not isinstance(cand, Mapping):
            continue
        cnpj = str(cand.get("cnpj") or "")
        if cand.get("accepted"):
            add_company_id(
                cnpj, "cnpj", "brazil_name_search",
                "alta" if cand.get("match") == "exact" else "media",
            )
        elif cnpj:
            discard(
                cnpj, "cnpj", "brazil_name_search",
                str(cand.get("reason") or
                    "candidato registro Brasile non accettato"),
            )

    # --- registro del target + persone collegate strutturate ---
    registry_entities(_mapping(data.get("company_registry")), "company_registry")
    registry_entities(_mapping(data.get("portugal_registry")), "portugal_registry")
    for section_name in ("gleif", "icij", "edgar", "regulators",
                         "sanctions_screening"):
        section = _mapping(data.get(section_name))
        for list_key in ("records", "matches", "companies", "authorized_casp",
                         "non_compliant", "results", "entities"):
            for item in _values(section.get(list_key)):
                if not isinstance(item, Mapping):
                    continue
                name = (item.get("name") or item.get("legal_name")
                        or item.get("legalName") or item.get("company")
                        or item.get("denominazione"))
                record_text = " ".join(
                    str(item.get(key) or "") for key in (
                        "description", "country", "country_code",
                        "jurisdiction", "address", "registered_address",
                        "domain", "website", "url", "site", "cnpj",
                        "lei", "vat", "nif"))
                if section_name == "icij":
                    # ICIJ (0.18.9): acronimo breve da solo non basta.
                    # Nodo solo se tipo Entity/Officer/Intermediary,
                    # match forte (match=true o score>=90) e nome
                    # completo: tutti i token distintivi (>=5) del
                    # contesto presenti nel candidato, o nome esatto.
                    # Record Address e match deboli: scartati, niente
                    # nodo e niente +15 nel verdetto.
                    record_type = str(item.get("type") or "")
                    score = item.get("score")
                    strong = bool(item.get("match")) or (
                        isinstance(score, (int, float)) and float(score) >= 90)
                    candidate_tokens = set(_name_tokens(name))
                    context_long = {
                        t for t in context_distinctive if len(t) >= 5}
                    full_name = bool(context_long) and all(
                        any(_tokens_match(t, c) for c in candidate_tokens)
                        for t in context_long)
                    exact_name = any(
                        _name_tokens(name) == _name_tokens(ctx)
                        for ctx in context_names if ctx.strip())
                    if record_type.lower() == "address":
                        ok, why = False, (
                            "ICIJ: omonimia debole, record di tipo Address, non "
                            "entita'/officer: menzione in leak, non un target")
                    elif not strong:
                        ok, why = False, (
                            f"ICIJ: omonimia debole, match debole (score {score}, "
                            "match=false) su nome/acronimo "
                            f"({', '.join(sorted(set(_name_tokens(name)) & context_generic)) or 'nessuno'}): "
                            "nessun nodo")
                    elif not (full_name or exact_name):
                        ok, why = False, (
                            "ICIJ: omonimia debole, nome completo non coincidente "
                            "col contesto (solo acronimo/token parziale): "
                            "nessun nodo")
                    else:
                        ok, why = True, ""
                else:
                    ok, why = relevance(str(name or ""), record_text, item,
                                        section_name)
                if not ok:
                    # Omonimia debole: niente nome, dominio o CNPJ in coda.
                    if name:
                        discard(name, "company_name", section_name, why)
                    for key in ("domain", "website", "url", "site"):
                        if item.get(key):
                            discard(item[key], "domain", section_name, why)
                    if item.get("cnpj"):
                        discard(item["cnpj"], "cnpj", section_name, why)
                    continue
                if name:
                    add_company_name(
                        name, section_name,
                        f"nome in {section_name} per {target}; match da verificare, "
                        "omonimia possibile", "bassa", rank=1,
                        weak=True, record_text=record_text, record=item,
                    )
                for key in ("domain", "website", "url", "site"):
                    if item.get(key):
                        add_url(item[key], section_name,
                                f"dominio in {section_name} per {target}", "bassa")
                if item.get("cnpj"):
                    add_company_id(item["cnpj"], "cnpj", section_name, "media")
    for item in _values(data.get("linked_people")):
        if isinstance(item, Mapping):
            relation = str(item.get("relation") or "persona collegata")
            add_person(item.get("name"), "linked_people",
                       f"{relation} di {target} da registro; "
                       "nome da verificare, omonimia possibile",
                       rank=role_rank(
                           relation,
                           item.get("status") == "cessato_dichiarato"
                           or relation.casefold().startswith("ex "),
                       ))
            if item.get("cnpj"):
                add_company_id(item["cnpj"], "cnpj", "linked_people")
    for item in _values(data.get("linked_companies")):
        if isinstance(item, Mapping):
            if item.get("cnpj"):
                add_company_id(item["cnpj"], "cnpj", "linked_companies")
            if item.get("name"):
                add_company_name(item["name"], "linked_companies",
                                 f"societa' collegata a {target}", "media", rank=0)
        else:
            add_company_name(item, "linked_companies",
                             f"societa' collegata a {target}", "media", rank=0)

    # --- JS pubblico: email/wallet/handle/link esterni ---
    js = _mapping(data.get("js_analysis"))
    if js:
        for email in _values(js.get("emails")):
            add_email(email, "js_analysis",
                      f"email nel codice JS pubblico di {target}", "media")
        for addresses in _mapping(js.get("wallets")).values():
            for address in _values(addresses):
                add_wallet(address, "js_analysis", "media")
        for handle in _values(js.get("handles")):
            add_username(handle, "js_analysis",
                         f"handle social nel JS pubblico di {target}; collegamento debole",
                         "bassa")
        for url in _values(js.get("external_urls")) + _values(js.get("urls")):
            add_url(url, "js_analysis",
                    f"dominio esterno nel JS pubblico di {target}", "bassa")
        for script in _values(js.get("scripts")):
            if isinstance(script, Mapping) and script.get("url"):
                add_url(script["url"], "js_analysis",
                        f"script caricato da {target}", "bassa")
        for endpoint in _values(js.get("endpoints")):
            if isinstance(endpoint, str) and "://" in endpoint:
                add_url(endpoint, "js_analysis",
                        f"endpoint esterno nel JS di {target}", "bassa")

    # --- contatti/crypto scoperti annidati (chiavi = identificatori) ---
    contacts = _mapping(data.get("discovered_contacts_analysis"))
    for email in _mapping(contacts.get("emails")):
        add_email(email, "discovered_contacts_analysis",
                  f"email trovata in {target} (analisi contatti annidata)")
    for phone in _mapping(contacts.get("phones")):
        add_phone(phone, "discovered_contacts_analysis",
                  f"telefono trovato in {target} (analisi contatti annidata)")
    crypto_pivot = _mapping(data.get("discovered_crypto_analysis"))
    for chain_values in crypto_pivot.values():
        if isinstance(chain_values, Mapping):
            for address in chain_values:
                add_wallet(address, "discovered_crypto_analysis")

    # --- social ufficiali + social pivot annidato ---
    for platform, handles in _mapping(data.get("social_profiles_found")).items():
        for handle in _values(handles):
            text = str(handle)
            if "://" in text or "/" in text:
                add_url(text, "social_profiles_found",
                        f"profilo {platform} linkato da {target}", "media")
            else:
                add_username(text, "social_profiles_found",
                             f"handle {platform} ufficiale linkato da {target}",
                             "media")
    social_pivot = _mapping(data.get("social_profile_pivot"))
    for handle in _values(social_pivot.get("handles_pivoted")):
        add_username(handle, "social_profile_pivot",
                     f"handle social pivotato da {target}", "media")
    for handle in _mapping(social_pivot.get("results")):
        add_username(handle, "social_profile_pivot",
                     f"handle social pivotato da {target}", "media")

    # --- Telegram: handle diretto, titolo marchio, descrizione, risultati ---
    telegram = _mapping(data.get("telegram"))
    if telegram:
        direct = _mapping(telegram.get("direct_handle_check"))
        if direct.get("checked_handle"):
            if direct.get("page_found"):
                add_username(direct["checked_handle"], "telegram",
                             f"canale Telegram @{direct['checked_handle']} "
                             f"verificato per {target}", "media")
                if direct.get("channel_title"):
                    add_company_name(
                        direct["channel_title"], "telegram",
                        f"titolo del canale Telegram @{direct['checked_handle']} "
                        f"collegato a {target}: marchio/societa' candidata",
                        "media", rank=1,
                    )
                extract_from_text(direct.get("channel_description"),
                                  "telegram", "media")
            else:
                discard(direct["checked_handle"], "username", "telegram",
                        "handle Telegram verificato ma pagina non trovata")
        search = _mapping(telegram.get("search_results"))
        for item in _values(search.get("results")):
            if isinstance(item, Mapping):
                item_text = " ".join(str(item.get(k) or "") for k in
                                     ("title", "snippet", "description"))
                ok, why = weak_item_relevant(item_text,
                                             str(item.get("url") or ""))
                if not ok:
                    if item.get("title"):
                        discard(item["title"], "company_name",
                                "telegram", why)
                    if item.get("url"):
                        discard(item["url"], "domain", "telegram", why)
                    continue
                if item.get("url"):
                    add_url(item["url"], "telegram",
                            f"risultato Telegram per {target}", "media")
                extract_from_text(item_text, "telegram", "bassa")

    # --- dorking / darkweb: domini e identificatori citati nei risultati ---
    for section_name in ("dorking", "darkweb"):
        section = _mapping(data.get(section_name))
        result_groups: list[Any] = []
        if _values(section.get("results")):
            result_groups.append(section.get("results"))
        for value in section.values():
            if isinstance(value, Mapping) and _values(value.get("results")):
                result_groups.append(value.get("results"))
        for results in result_groups:
            for item in _values(results):
                if isinstance(item, Mapping):
                    item_text = " ".join(str(item.get(k) or "") for k in
                                         ("title", "snippet", "description"))
                    ok, why = weak_item_relevant(
                        item_text, str(item.get("url") or ""))
                    if not ok:
                        if item.get("title"):
                            discard(item["title"], "company_name",
                                    section_name, why)
                        if item.get("url"):
                            discard(item["url"], "domain",
                                    section_name, why)
                        continue
                    if item.get("url"):
                        add_url(item["url"], section_name,
                                f"dominio nei risultati {section_name} per {target}",
                                "bassa")
                    # Titolo con CNPJ valido nello snippet: ragione
                    # sociale Brasile collegata (nome -> CNPJ/soci).
                    if item.get("title") and any(
                            is_valid_cnpj(re.sub(r"\D", "", c))
                            for c in re.findall(
                                r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\b\d{14}\b",
                                item_text)):
                        add_company_name(
                            item["title"], section_name,
                            f"ragione sociale con CNPJ citato in {section_name} per {target}",
                            "media", rank=0)
                    extract_from_text(
                        item_text + " " + str(item.get("url") or ""),
                        section_name, "media", identifiers_only=True,
                    )
                elif isinstance(item, str):
                    ok, why = weak_item_relevant(item)
                    if not ok:
                        discard(item, "domain", section_name, why)
                        continue
                    add_url(item, section_name,
                            f"risultato {section_name} per {target}", "bassa")

    # --- registry_pivot / domain_pivot (report precedenti + WHOIS) ---
    registry_pivot = _mapping(data.get("registry_pivot"))
    for link in _values(registry_pivot.get("links")):
        if not isinstance(link, Mapping):
            continue
        confidence = "alta" if link.get("strength") == "strong" else "media"
        entries = [e for e in _values(link.get("linked")) if isinstance(e, Mapping)]
        if not entries:
            entries = [{"linked_target": t} for t in _values(link.get("linked_targets"))]
        for entry in entries:
            linked = str(entry.get("linked_target") or "").strip()
            linked_type = str(entry.get("linked_target_type") or "")
            if linked:
                kind = linked_type or classify_target_details(linked)["type"]
                if kind == "cnpj":
                    add_company_id(linked, "cnpj", "registry_pivot", confidence)
                elif kind in {"piva", "nif_pt"}:
                    add_company_id(linked, kind, "registry_pivot", confidence)
                elif kind == "email":
                    add_email(linked, "registry_pivot",
                              f"email collegata da registro a {target}", confidence)
                elif kind == "phone":
                    add_phone(linked, "registry_pivot",
                              f"telefono collegato da registro a {target}", confidence)
                elif kind == "domain":
                    add_domain(linked, "registry_pivot",
                               f"dominio collegato da registro a {target}", confidence)
                elif kind == "person":
                    add_person(linked, "registry_pivot",
                               f"persona collegata da registro a {target}; omonimia possibile",
                               confidence=confidence)
                elif kind == "company_name":
                    add_company_name(linked, "registry_pivot",
                                     f"societa' collegata da registro a {target}",
                                     confidence, rank=0)
                elif kind == "iban":
                    add_iban(linked, "registry_pivot", confidence)
                elif kind.startswith("wallet"):
                    add_wallet(linked, "registry_pivot", confidence)
                elif kind == "username":
                    add_username(linked, "registry_pivot",
                                 f"username collegato da registro a {target}", confidence)
                else:
                    discard(linked, kind or "unknown", "registry_pivot",
                            "tipo target collegato non riconosciuto")
            if entry.get("company"):
                add_company_name(entry["company"], "registry_pivot",
                                 f"societa' di registro collegata a {target} "
                                 f"({link.get('type') or 'registro'})",
                                 confidence, rank=0)
    for entry in _values(registry_pivot.get("domain_links")):
        if isinstance(entry, Mapping):
            if entry.get("linked_target"):
                add_domain(entry["linked_target"], "registry_pivot",
                           f"dominio gia' noto collegato a {target}", "media")
            if entry.get("company"):
                add_company_name(entry["company"], "registry_pivot",
                                 f"societa' dichiarata per il dominio di {target}",
                                 "media", rank=0)
    domain_pivot = _mapping(data.get("domain_pivot"))
    if domain_pivot:
        if domain_pivot.get("domain"):
            if domain_pivot.get("free_provider"):
                discard(domain_pivot["domain"], "domain", "domain_pivot",
                        "provider email gratuito, non identifica una societa'")
            else:
                add_domain(domain_pivot["domain"], "domain_pivot",
                           f"dominio dell'email {target}", "alta")
        if domain_pivot.get("declares_company"):
            add_company_name(domain_pivot["declares_company"], "domain_pivot",
                             f"organizzazione dichiarata nel WHOIS del dominio di {target}",
                             "media", rank=0)

    # --- WHOIS: email, organizzazione, registrante ---
    for section_name in ("whois", "domain_whois"):
        whois_raw = str(_mapping(data.get(section_name)).get("raw") or "")
        if not whois_raw:
            continue
        for email in re.findall(
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", whois_raw
        ):
            add_email(email, section_name,
                      f"email registrante WHOIS di {target}", "media")
        for match in re.finditer(
            r"(?im)^(?:registrant organization|orgname|organisation|owner):\s*(.+)$",
            whois_raw,
        ):
            value = match.group(1).strip()
            if value and not re.search(
                r"redact|privacy|not disclosed|withheld|\[", value, re.I
            ):
                add_company_name(value, section_name,
                                 f"organizzazione registrante WHOIS di {target}",
                                 "media", rank=0)
        for match in re.finditer(
            r"(?im)^(?:registrant name|person):\s*(.+)$", whois_raw
        ):
            value = match.group(1).strip()
            if value and not re.search(
                r"redact|privacy|not disclosed|withheld|\[", value, re.I
            ):
                if _person_name_ok(value):
                    add_person(value, section_name,
                               f"registrante WHOIS di {target}; omonimia possibile",
                               rank=1, confidence="bassa")
                else:
                    add_company_name(value, section_name,
                                     f"registrante WHOIS di {target}",
                                     "bassa", rank=1)

    # --- DNS / SSL: MX, SAN, CNAME/NS (infra scartata con motivo) ---
    dns = _mapping(data.get("dns"))
    for record in _values(dns.get("MX")):
        host = str(record).split()[-1] if str(record).split() else ""
        add_domain(host, "dns", f"server MX di {target}", "media")
    for record_type in ("NS", "CNAME"):
        for record in _values(dns.get(record_type)):
            add_domain(str(record).split()[-1] if str(record).split() else record,
                       "dns", f"record {record_type} di {target}", "bassa")
    for record in _values(dns.get("TXT")):
        for include in re.findall(r"include:([a-z0-9.-]+\.[a-z]{2,})", str(record), re.I):
            add_domain(include, "dns", f"SPF include di {target}", "bassa")
        extract_from_text(record, "dns", "bassa")
    ssl_data = _mapping(data.get("ssl")) or _mapping(data.get("tls"))
    for domain in _values(ssl_data.get("san_domains")):
        add_domain(domain, "ssl", f"dominio nel certificato TLS di {target}", "media")
    subject = _mapping(ssl_data.get("subject"))
    if subject.get("commonName"):
        add_domain(subject["commonName"], "ssl",
                   f"common name TLS di {target}", "media")

    # --- domini collegati: sottodomini, superficie, simili, co-hosting ---
    subdomains = _mapping(data.get("subdomains"))
    for value in _values(subdomains.get("subdomains")):
        add_domain(value, "subdomains", f"sottodominio reale di {target}", "media")
    surface = _mapping(data.get("domain_surface"))
    for entry in _values(surface.get("hosts")):
        if not isinstance(entry, Mapping):
            add_domain(entry, "domain_surface",
                       f"host osservato per {target}", "media")
            continue
        sources = ", ".join(str(s) for s in _values(entry.get("sources")))
        if entry.get("generated"):
            add_domain(entry.get("host"), "domain_surface",
                       f"permutazione generata di {target} che risolve in DNS "
                       f"({sources}); non osservata da fonti, da verificare",
                       "bassa")
        else:
            add_domain(entry.get("host"), "domain_surface",
                       f"host osservato per {target} da {sources or 'superficie dominio'}",
                       "media")
        for cname in _values(entry.get("cname")):
            add_domain(cname, "domain_surface",
                       f"CNAME di host di {target}", "bassa")
    for group in _values(surface.get("groups_by_ip")):
        if isinstance(group, Mapping):
            for host in _values(group.get("hosts")):
                add_domain(host, "domain_surface",
                           f"host sullo stesso IP di {target}", "bassa")
    for value in _values(surface.get("permutations_resolved")):
        add_domain(value, "domain_surface",
                   f"permutazione risolta di {target}; da verificare", "bassa")
    similar = _mapping(data.get("similar_domains"))
    for item in _values(similar.get("registered_found")):
        domain = item.get("domain") if isinstance(item, Mapping) else item
        add_domain(domain, "similar_domains",
                   f"variante typosquat registrata di {target}; collegamento da verificare",
                   "bassa")
    for section_name in ("reverse_ip", "hackertarget_reverse_ip"):
        reverse_ip = _mapping(data.get(section_name))
        co_hosted = _values(reverse_ip.get("co_hosted_domains")) or \
            _values(reverse_ip.get("domains"))
        if not co_hosted:
            continue
        isp = str(_mapping(data.get("ip_info")).get("isp") or "")
        if len(co_hosted) > REVERSE_IP_SIGNAL_THRESHOLD or is_generic_infra(isp):
            reason = (
                f"co-hosting affollato ({len(co_hosted)} domini sullo stesso IP): "
                "segnale troppo debole"
                if len(co_hosted) > REVERSE_IP_SIGNAL_THRESHOLD
                else f"co-hosting su infrastruttura condivisa ({isp}): "
                     "non prova di legame"
            )
            values = sorted({_clean_domain(v) or str(v) for v in co_hosted})
            key = ("domain", f"co-hosted:{section_name}", reason)
            discarded[key] = {
                "value": f"{len(values)} domini co-hosted",
                "values": values,
                "type": "domain",
                "from_target": target,
                "source": section_name,
                "discard_reason": reason,
                "skip_reason": reason,
            }
        else:
            for value in co_hosted:
                add_domain(value, section_name,
                           f"condivide l'IP con {target} ({len(co_hosted)} domini su "
                           "quell'IP); co-hosting debole, non prova di stesso proprietario",
                           "bassa")

    # --- URL storici / urlscan / esposizioni / media ---
    historical = _mapping(data.get("historical_urls"))
    for item in _values(historical.get("urls")) + _values(historical.get("interesting")):
        url = item.get("url") if isinstance(item, Mapping) else item
        if isinstance(url, str):
            add_url(url, "historical_urls",
                    f"host negli URL storici di {target}", "bassa")
    for section_name in ("urlscan_search", "domain_urlscan_search", "otx",
                         "domain_otx", "virustotal", "domain_virustotal"):
        section = _mapping(data.get(section_name))
        for list_key in ("results", "urls", "domains", "pulses"):
            for item in _values(section.get(list_key)):
                if isinstance(item, Mapping):
                    for key in ("url", "domain", "hostname", "host"):
                        if item.get(key):
                            add_url(item[key], section_name,
                                    f"dominio in {section_name} per {target}", "bassa")
                            break
                elif isinstance(item, str):
                    add_url(item, section_name,
                            f"dominio in {section_name} per {target}", "bassa")
    exposures = _mapping(data.get("exposures"))
    for bucket in _values(exposures.get("buckets")):
        if isinstance(bucket, Mapping):
            for key in ("url", "domain", "name", "bucket"):
                if bucket.get(key):
                    add_url(bucket[key], "exposures",
                            f"bucket pubblico collegato a {target}", "bassa")
                    break
        elif isinstance(bucket, str):
            add_url(bucket, "exposures",
                    f"bucket pubblico collegato a {target}", "bassa")
    for item in _values(exposures.get("takeover")):
        if isinstance(item, Mapping):
            for key in ("host", "domain", "cname"):
                if item.get(key):
                    add_domain(item[key], "exposures",
                               f"host takeover collegato a {target}", "bassa")
    media = _mapping(data.get("media_analysis"))
    for key in ("image_urls_found", "pdf_urls_found", "urls"):
        for url in _values(media.get(key)):
            if isinstance(url, str):
                add_url(url, "media_analysis",
                        f"risorsa media linkata da {target}", "bassa")

    # --- wallet gia' nel report + controparti/cluster (tutte, con priorita') ---
    for wallet in _values(data.get("wallets")):
        wallet_data = _mapping(wallet)
        for address in _values(wallet_data.get("addresses")):
            add_wallet(address, "wallets")
        add_wallet(wallet_data.get("address"), "wallets")
    for snapshot in _values(data.get("wallet_snapshots")):
        add_wallet(_mapping(snapshot).get("address"), "wallet_snapshots")
    family = _mapping(data.get("wallet_family"))
    for addresses in family.values():
        for address in _values(addresses):
            if isinstance(address, str):
                add_wallet(address, "wallet_family", "media")
    heuristic = _mapping(data.get("crypto_heuristic"))
    counterparties = [
        item for item in _values(heuristic.get("counterparties"))
        if isinstance(item, Mapping)
    ]
    # Ordinate per rilevanza: etichette/volume/frequenza prima; nessuna
    # controparte viene nascosta da un tetto interno all'estrazione.
    def _counterparty_rank(item: Mapping[str, Any]) -> tuple[int, float, int]:
        volume = float(item.get("total_in") or 0) + float(item.get("total_out") or 0)
        return (0 if item.get("labels") else 1, -volume,
                -int(item.get("tx_count") or 0))

    for item in sorted(counterparties, key=_counterparty_rank):
        address = str(item.get("address") or "")
        if not address:
            continue
        labels = item.get("labels") or []
        if labels:
            confidence, rank = "alta", 0
        elif int(item.get("tx_count") or 0) >= 3:
            confidence, rank = "media", 1
        else:
            confidence, rank = "bassa", 2
        add_wallet(
            address, "crypto_heuristic", confidence,
            reason=(
                f"controparte del wallet {target} ({item.get('tx_count', '?')} tx, "
                f"direzione {item.get('direction', '?')}"
                + (f", etichette {labels}" if labels else "")
                + "); indirizzo, non identita'"
            ),
            rank=rank,
        )
    cluster = _mapping(heuristic.get("cluster"))
    for address in _values(cluster.get("co_spend_addresses")):
        add_wallet(address, "crypto_heuristic", "media",
                   reason=f"indirizzo cluster co-spend di {target}; "
                          "controllo comune probabile, non provato", rank=1)
    exposure = _mapping(heuristic.get("exposure"))
    for kind, addresses in exposure.items():
        for address in _values(addresses):
            value = address.get("address") if isinstance(address, Mapping) else address
            add_wallet(value, "crypto_heuristic", "alta",
                       reason=f"controparte con esposizione {kind} di {target}",
                       rank=0)

    # --- username scan: footprint, contatti profilo, alias ---
    footprint = _mapping(data.get("username_footprint"))
    for tool_data in footprint.values():
        if not isinstance(tool_data, Mapping):
            continue
        for url in _values(tool_data.get("found_on")):
            if isinstance(url, str):
                add_url(url, "username_footprint",
                        f"profilo trovato per {target}", "bassa")
        for alias in _values(tool_data.get("aliases")):
            add_username(alias, "username_footprint",
                         f"alias scoperto per {target}; collegamento debole", "bassa")
    contact_discovery = _mapping(data.get("contact_discovery"))
    for contact in _values(contact_discovery.get("contacts_found")):
        if not isinstance(contact, Mapping):
            continue
        corroborated = str(contact.get("match_status") or "") in {
            "collegamento_corroborato", "variante_corroborata",
            "alias_corroborato",
        }
        contact_confidence = "media" if corroborated else "bassa"
        contact_caveat = (
            "" if corroborated
            else "; profilo non corroborato, possibile omonimo"
        )
        for key, value in contact.items():
            lowered = str(key).lower()
            if "email" in lowered:
                for item in _values(value) or [value]:
                    add_email(item, "contact_discovery",
                              f"email pubblica in bio profilo di {target}{contact_caveat}",
                              contact_confidence)
            elif "phone" in lowered or "telefone" in lowered:
                for item in _values(value) or [value]:
                    add_phone(item, "contact_discovery",
                              f"telefono pubblico in bio profilo di {target}{contact_caveat}",
                              contact_confidence)
            elif lowered in {"name", "full_name", "nome", "possible_display_name"}:
                add_person(value, "contact_discovery",
                           f"nome in bio profilo di {target}; omonimia possibile",
                           confidence="bassa")
            elif lowered in {"url", "website", "link", "external_url"}:
                for item in _values(value) or [value]:
                    if isinstance(item, str):
                        add_url(item, "contact_discovery",
                                f"link in bio profilo di {target}{contact_caveat}",
                                contact_confidence)
            elif lowered in {"username", "handle"}:
                add_username(value, "contact_discovery",
                             f"handle in bio profilo di {target}{contact_caveat}",
                             contact_confidence)

    # --- tool esterni opt-in: entita' importate con provenienza ---
    external = _mapping(data.get("external_tools"))
    for item in _values(external.get("entities")):
        if not isinstance(item, Mapping):
            continue
        entity_type = str(item.get("type") or "")
        value = str(item.get("value") or "").strip()
        source = str(item.get("source") or "external_tools")
        confidence = str(item.get("confidence") or "media")
        if confidence not in {"alta", "media", "bassa"}:
            confidence = "media"
        if entity_type == "domain":
            add_domain(value, source,
                       f"dominio da tool esterno ({source}) su {target}", confidence)
        elif entity_type == "email":
            add_email(value, source,
                      f"email da tool esterno ({source}) su {target}", confidence)
        elif entity_type == "username":
            add_username(value, source,
                         f"profilo username da tool esterno ({source}); collegamento debole",
                         "bassa")
        elif entity_type in {"wallet", "wallet_tron", "wallet_blockchain"}:
            add_wallet(value, source, confidence)
        elif entity_type == "phone":
            add_phone(value, source,
                      f"telefono da tool esterno ({source}) su {target}", confidence)
        elif entity_type == "cnpj":
            add_company_id(value, "cnpj", source, confidence)
        elif entity_type in {"piva", "nif_pt"}:
            add_company_id(value, entity_type, source, confidence)
        elif entity_type == "iban":
            add_iban(value, source, confidence)
        elif entity_type == "person":
            add_person(value, source,
                       f"persona da tool esterno ({source}) su {target}; omonimia possibile",
                       confidence=confidence)
        elif entity_type == "company_name":
            add_company_name(value, source,
                             f"societa' da tool esterno ({source}) su {target}",
                             confidence, rank=1,
                             weak=confidence != "alta")
        elif value:
            discard(value, entity_type or "unknown", source,
                    "tipo entita' tool esterno non pivotabile")

    # --- walker strutturato di completamento sulle sezioni rilevanti ---
    # Cattura le forme annidate non coperte sopra (contatti scoperti con
    # dorking/telegram interni, social pivot con contact_discovery,
    # findings con parametri identificativi) senza mai leggere
    # raw_sources/segreti/HTML/AI.
    _walk_structured(data, target, add_email, add_phone, add_company_id,
                     add_iban, add_wallet, add_username, add_domain, add_url,
                     add_company_name, add_person, extract_from_text,
                     relevance, weak_item_relevant)

    entities = sorted(found.values(), key=lambda entity: entity.priority)
    found_keys = {entity.key for entity in entities}
    discarded_list = [
        item for item in discarded.values()
        if entity_key(item["type"], item["value"]) not in found_keys
    ]
    discarded_list.sort(key=lambda item: (item["type"], item["value"].lower()))
    return entities, discarded_list


def extract_entities(
    data: Mapping[str, Any], target: str, target_type: str = ""
) -> list[PivotEntity]:
    """Solo le entita' pivotabili (compatibilita'); vedi la versione dettagliata."""
    entities, _ = extract_entities_detailed(data, target, target_type)
    return entities


_WALK_SECTIONS = (
    "http_fingerprint", "additional_pages", "archived_homepage",
    "hunter", "theharvester", "social_profiles_found", "social_profile_pivot",
    "js_analysis", "discovered_contacts_analysis", "discovered_crypto_analysis",
    "discovered_company_analysis", "company_registry", "portugal_registry",
    "linked_people", "linked_companies", "telegram", "dorking", "darkweb",
    "registry_pivot", "domain_pivot", "domain_whois", "whois", "dns", "ssl",
    "subdomains", "domain_surface", "similar_domains", "reverse_ip",
    "historical_urls", "exposures", "media_analysis", "crypto_heuristic",
    "wallets", "wallet_snapshots", "wallet_family", "username_footprint",
    "contact_discovery", "external_tools", "findings", "site_findings",
    "gleif", "icij", "edgar", "regulators", "sanctions_screening",
    "modern_checks", "phone_analysis",
)
_WALK_SKIP_KEYS = frozenset({
    "raw_sources", "raw", "raw_output", "_html_sample", "_visible_text",
    "secrets_redacted", "all_headers", "cookies", "query", "_note", "note",
    "error", "errors", "status", "source_status", "verdict", "timeline",
    "gemini_analysis", "ai_insights", "evidence_bundle", "performance",
    "target", "target_raw", "target_normalized", "scanned_at",
    "source_file", "prior_reports_dir", "sha256", "favicon_hash",
    "analytics_ids", "password", "token", "api_key", "secret", "cookie",
    "authorization", "sessionid", "private_key",
})


_WEAK_WALK_SOURCES = frozenset({
    "gleif", "icij", "edgar", "regulators", "sanctions_screening",
    "dorking", "darkweb",
})


def _walk_structured(data, target, add_email, add_phone, add_company_id,
                     add_iban, add_wallet, add_username, add_domain, add_url,
                     add_company_name, add_person, extract_from_text,
                     relevance=None, weak_item_relevant=None) -> None:
    """Completamento per chiave strutturata; profondita' limitata, no raw."""

    def classify_key(key: str) -> str | None:
        lowered = key.lower()
        if lowered in _WALK_SKIP_KEYS or lowered.startswith("_"):
            return None
        if "email" in lowered or lowered in {"correio", "mail"}:
            return "email"
        if "telefone" in lowered or "phone" in lowered or lowered in {"tel", "whatsapp"}:
            return "phone"
        if lowered in {"cnpj", "cnpj_socio", "cnpj_cpf_do_socio"}:
            return "cnpj"
        if lowered in {"piva", "vat", "vat_id", "nipc"}:
            return "piva"
        if lowered in {"nif"}:
            return "nif_pt"
        if "iban" in lowered:
            return "iban"
        if "wallet" in lowered or lowered in {"counterparty", "co_spend_addresses"}:
            return "wallet"
        if lowered in {"username", "handle", "checked_handle", "aliases"}:
            return "username"
        if lowered in {"domain", "host", "hostname", "dominio"}:
            return "domain"
        if lowered in {"url", "urls", "link", "links", "website", "homepage",
                       "external_url", "external_urls", "found_on", "final_url"}:
            return "url"
        if lowered in {"razao_social", "nome_fantasia", "trade_name",
                       "company_name", "organization", "declares_company",
                       "channel_title", "legal_name", "company"}:
            return "company_name"
        if lowered in {"title", "snippet", "description", "bio",
                       "channel_description"}:
            return "text"
        return None

    def emit(kind: str, value: Any, source: str) -> None:
        if isinstance(value, Mapping):
            for sub in value.values():
                emit(kind, sub, source)
            return
        if isinstance(value, (list, tuple, set)):
            for sub in value:
                emit(kind, sub, source)
            return
        if not isinstance(value, (str, int)):
            return
        text = str(value).strip()
        if not text:
            return
        # Il walker non deve aggirare il cancello anti-omonimia delle
        # sezioni deboli (ICIJ/dorking/...): stesso controllo, duplicati
        # gia' aggiunti dalla sezione esplicita restano in coda.
        if source in _WEAK_WALK_SOURCES and relevance is not None:
            if kind == "text":
                if weak_item_relevant is not None and \
                        not weak_item_relevant(text)[0]:
                    return
            elif kind != "company_name" and not relevance(text)[0]:
                return
        if source == "telegram" and kind == "text" and \
                weak_item_relevant is not None and \
                not weak_item_relevant(text)[0]:
            return
        reason = f"valore strutturato {kind} in {source} per {target}"
        if kind == "email":
            add_email(text, source, reason, "media")
        elif kind == "phone":
            add_phone(text, source, reason, "media")
        elif kind in {"cnpj", "piva", "nif_pt"}:
            add_company_id(text, kind, source, "media")
        elif kind == "iban":
            add_iban(text, source, "media")
        elif kind == "wallet":
            add_wallet(text, source, "media")
        elif kind == "username":
            add_username(text, source, reason, "bassa")
        elif kind == "domain":
            if " " not in text and "." in text:
                add_domain(text, source, reason, "bassa")
        elif kind == "url":
            if " " not in text and "." in text:
                add_url(text, source, reason, "bassa")
        elif kind == "company_name":
            add_company_name(text, source, reason, "bassa", rank=1,
                             weak=source in _WEAK_WALK_SOURCES)
        elif kind == "text":
            extract_from_text(text, source, "bassa",
                              identifiers_only=source in _WEAK_WALK_SOURCES)

    def walk(value: Any, source: str, depth: int) -> None:
        if depth > 7:
            return
        if isinstance(value, Mapping):
            for key, item in value.items():
                key_text = str(key)
                if key_text.lower() in _WALK_SKIP_KEYS:
                    continue
                # Chiavi-identificatore (contatti/crypto/societa' scoperti).
                if depth <= 3 and isinstance(item, (Mapping, list)):
                    kind = classify_target_details(key_text)["type"]
                    if kind == "email":
                        add_email(key_text, source,
                                  f"email scoperta in {source} per {target}", "media")
                    elif kind == "phone":
                        add_phone(key_text, source,
                                  f"telefono scoperto in {source} per {target}", "media")
                    elif kind in {"cnpj", "piva", "nif_pt"}:
                        add_company_id(key_text, kind, source, "media")
                    elif kind == "iban":
                        add_iban(key_text, source, "media")
                    elif kind.startswith("wallet"):
                        add_wallet(key_text, source, "media")
                kind = classify_key(key_text)
                if kind:
                    emit(kind, item, source)
                walk(item, source, depth + 1)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item, source, depth + 1)

    for section_name in _WALK_SECTIONS:
        section = data.get(section_name)
        if section:
            walk(section, section_name, 0)


ScanCallable = Callable[..., Mapping[str, Any]]
PersistCallable = Callable[[str, Mapping[str, Any]], Any]
ProgressCallable = Callable[[str], None]


@dataclass
class PivotConfig:
    depth: int = 2
    max_targets: int = 25
    budget_seconds: float = 3600.0
    target_timeout: float = 240.0
    seed_timeout: float = 600.0
    subdomain_timeout: float = 600.0
    progress_interval: float = 15.0
    type_caps: Mapping[str, int] = field(default_factory=lambda: dict(DEFAULT_TYPE_CAPS))
    # Scansioni parallele nella cascata (default iSH-safe, ordine
    # di elaborazione deterministico: i risultati si processano
    # nell'ordine di coda, non di completamento).
    workers: int = 4
    # Cascata assistita IA (0.18.12, opt-in): l'IA propone pertinenza
    # dei candidati in coda; le regole decidono inclusione, tetti,
    # budget e verdetto. Timeout duro: oltre, fallback a regole.
    ai_priority: bool = False
    ai_priority_timeout: float = 45.0
    ai_priority_max_candidates: int = 60
    # Budget totale (0.18.39): seed, target scoperti, ranking IA e
    # sintesi IA finale stanno dentro budget_seconds. La riserva di
    # finalizzazione e' il tempo tenuto da parte in coda per la
    # sintesi IA/report: le scansioni si fermano prima, non dopo.
    finalization_reserve_seconds: float = 0.0
    # Riferimento caso propagato a executive/report di rete.
    case_ref: str = ""


_WEAK_BRANCH_SOURCES = frozenset({
    "dorking", "darkweb", "js_analysis", "icij", "historical_urls",
    "urlscan_search", "domain_urlscan_search", "media_analysis",
    "username_footprint", "reverse_ip", "hackertarget_reverse_ip",
})


def _pertinent_targets(nodes, correlations) -> tuple[set[str], list[str]]:
    """Rami pertinenti vs deboli (0.18.9).

    Pertinente: seed, o figlio di un pertinente con collegamento forte
    o fonte strutturata (registro, sottodominio, Telegram verificato,
    WHOIS, simili brand). Ramo debole: nato da menzione/review/JS
    esterno/ICIJ debole o da un ramo debole: escluso dal verdetto di
    rete, salvo correlazione forte con un pertinente.
    """
    pertinent: set[str] = set()
    excluded: list[str] = []
    strong_corr_targets: set[str] = set()
    for corr in correlations:
        if corr.get("strength") == "strong":
            strong_corr_targets.update(str(t) for t in _values(corr.get("targets")))
    def _depth(node) -> int:
        try:
            return int(node.get("depth") or 0)
        except (TypeError, ValueError):
            return 0
    ordered = sorted(nodes, key=_depth)
    for node in ordered:
        target = str(node.get("target") or "")
        if not target:
            continue
        depth = _depth(node)
        parent = str(node.get("from_target") or "")
        source = str(node.get("source") or "")
        if depth == 0 or source == "seed":
            pertinent.add(target)
        elif parent in pertinent and source not in _WEAK_BRANCH_SOURCES:
            pertinent.add(target)
        elif target in strong_corr_targets and parent in pertinent:
            pertinent.add(target)
        else:
            excluded.append(target)
    # Correlazione forte con un pertinente riabilita il nodo (non i figli).
    for target in list(excluded):
        if target in strong_corr_targets and pertinent & strong_corr_targets:
            pertinent.add(target)
            excluded.remove(target)
    return pertinent, excluded


def network_verdict(
    nodes: Sequence[Mapping[str, Any]],
    correlations: Sequence[Mapping[str, Any]],
    skipped: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Verdetto di rete ponderato (0.18.9), regole VERDICT_RULES pivot.

    Solo i rami pertinenti contano: un dominio citato in una review o
    caricato da JS esterno (fb.me ALTO RISCHIO) non contamina il
    verdetto del ramo reale. Bonus solo per identificatori forti
    condivisi tra pertinenti; correlazioni deboli nessun bonus.
    """

    pertinent, excluded = _pertinent_targets(nodes, correlations)
    pertinent_nodes = [
        node for node in nodes if str(node.get("target")) in pertinent
    ]
    verdict_nodes = [
        node for node in pertinent_nodes
        if node.get("status") in {"ok", "partial"}
        and _mapping(node.get("verdict"))
    ]
    verdicts = [_mapping(node.get("verdict")) for node in verdict_nodes]
    incomplete_nodes = [
        str(node.get("target")) for node in pertinent_nodes
        if node.get("status") != "ok" or not _mapping(node.get("verdict"))
    ]
    # Target pertinenti mai scansionati per budget/tetto: copertura
    # incompleta anche se i nodi scansionati sono tutti puliti.
    # Oltre profondita' e anti-ciclo sono scope dichiarato, non gap.
    unscanned = [
        str(item.get("value") or item.get("target") or "")
        for item in skipped
        if any(
            marker in str(item.get("skip_reason") or "")
            for marker in ("budget", "tetto per tipo")
        )
    ]
    unscanned = [name for name in unscanned if name]
    coverage = {
        "pertinent_total": len(pertinent_nodes),
        "with_verdict": len(verdict_nodes),
        "complete_ok": len(pertinent_nodes) - len(incomplete_nodes),
        "incomplete_targets": incomplete_nodes,
        "unscanned_targets": unscanned,
        "complete": (
            bool(pertinent_nodes) and not incomplete_nodes and not unscanned
        ),
    }
    if not verdicts:
        return {
            "verdict": "DA VERIFICARE",
            "score": 0,
            "reasons": ["nessun target pertinente scansionato con successo: verdetto di rete non calcolabile"],
            "strong_shared": 0,
            "weak_shared": 0,
            "pertinent_targets": sorted(pertinent),
            "excluded_weak_branches": excluded,
            "coverage": coverage,
            "decision_basis": "copertura insufficiente: nessun verdetto pertinente utilizzabile",
            "next_checks": ["riscansionare i target pertinenti in errore o senza verdetto"],
        }
    pertinent_corr = [
        c for c in correlations
        if {str(t) for t in _values(c.get("targets"))} & pertinent
        and not ({str(t) for t in _values(c.get("targets"))} - pertinent)
    ]
    def corr_key(c):
        return (
            str(c.get("strength") or ""), str(c.get("type") or ""),
            str(c.get("value") or ""),
            tuple(sorted(str(t) for t in _values(c.get("targets")))),
        )
    pertinent_corr = list({corr_key(c): c for c in pertinent_corr}.values())
    strong = [c for c in pertinent_corr if c.get("strength") == "strong"]
    weak = [c for c in pertinent_corr if c.get("strength") != "strong"]
    def safe_score(v):
        try:
            value = float(v.get("score") or 0)
        except (TypeError, ValueError):
            return 0
        if value != value or value in {float("inf"), float("-inf")}:
            return 0
        return max(0, min(100, int(round(value))))
    worst_score = max((safe_score(v) for v in verdicts), default=0)
    bonus = min(15, 5 * len(strong))
    score = min(100, worst_score + bonus)
    levels = [str(v.get("verdict") or "") for v in verdicts]
    reasons: list[str] = []
    suspect_nodes = [
        str(node.get("target"))
        for node in nodes
        if str(node.get("target")) in pertinent
        and _mapping(node.get("verdict")).get("verdict") in {"SOSPETTO", "ALTO RISCHIO"}
    ]
    if "ALTO RISCHIO" in levels:
        verdict = "ALTO RISCHIO"
        reasons.append(f"almeno un target pertinente e' ALTO RISCHIO: {', '.join(suspect_nodes)}")
    elif "SOSPETTO" in levels:
        verdict = "SOSPETTO"
        reasons.append(f"target pertinenti sospetti nella rete: {', '.join(suspect_nodes)}")
        if strong:
            reasons.append(
                f"{len(strong)} identificatori forti condivisi collegano i target pertinenti: il rischio non e' isolato"
            )
        elif len(suspect_nodes) == 1:
            reasons.append(
                "nessun identificatore forte condiviso: il sospetto resta sul singolo target, il collegamento con gli altri non e' provato"
            )
    elif (
        all(level == "PULITO" for level in levels)
        and worst_score == 0
        and not weak and coverage["complete"]
    ):
        verdict = "PULITO"
        reasons.append("tutti i target pertinenti scansionati completamente, PULITO e nessun segnale debole condiviso")
    else:
        verdict = "DA VERIFICARE"
        reasons.append(
            "nessun target pertinente sospetto, ma dati insufficienti o segnali deboli da chiarire"
        )
        if incomplete_nodes:
            reasons.append(
                "PULITO vietato: copertura pertinente incompleta "
                f"({', '.join(incomplete_nodes[:8])})"
            )
        if unscanned:
            reasons.append(
                "PULITO vietato: target scoperti non scansionati per "
                f"budget/tetto ({', '.join(unscanned[:8])})"
            )
        if score >= 30:
            score = 29
            reasons.append(
                "punteggio limitato sotto soglia: gli identificatori condivisi collegano, non provano un illecito"
            )
    if excluded:
        reasons.append(
            f"{len(excluded)} rami deboli esclusi dal verdetto (menzioni/review/JS esterni/omonimie): "
            + ", ".join(excluded[:8])
        )
    for item in strong[:5]:
        reasons.append(
            f"collegamento forte: {item.get('type')} {item.get('value')} condiviso da "
            f"{', '.join(str(t) for t in _values(item.get('targets')))}"
        )
    for item in weak[:3]:
        reasons.append(
            f"segnale debole (non prova): {item.get('type')} {item.get('value')} condiviso da "
            f"{', '.join(str(t) for t in _values(item.get('targets')))}"
        )
    if verdict == "PULITO":
        basis = "copertura pertinente completa, zero sospetti e zero segnali deboli condivisi"
        next_checks = ["nessuna verifica obbligatoria dai dati raccolti; ricontrollare se emergono nuovi collegamenti"]
    elif verdict in {"SOSPETTO", "ALTO RISCHIO"}:
        basis = "almeno un target pertinente sospetto; bonus solo da identificatori forti condivisi deduplicati"
        next_checks = [
            "verificare i target sospetti e i collegamenti forti citati",
            "distinguere collegamenti provati da omonimie prima di attribuire responsabilita'",
        ]
    else:
        basis = "nessun sospetto pertinente provato, ma copertura o segnali deboli impediscono PULITO"
        next_checks = []
        if incomplete_nodes:
            next_checks.append("completare le scansioni pertinenti parziali/in errore")
        if unscanned:
            next_checks.append(
                "riprendere la cascata (--resume) o aumentare "
                "budget/max-targets per i target non scansionati"
            )
        if weak:
            next_checks.append("chiarire i segnali deboli condivisi o scartarli come omonimie/infrastruttura")
        if not next_checks:
            next_checks.append("raccogliere una fonte indipendente sui collegamenti principali")
    return {
        "verdict": verdict,
        "score": score,
        "reasons": reasons,
        "strong_shared": len(strong),
        "weak_shared": len(weak),
        "worst_target_score": worst_score,
        "shared_bonus": bonus,
        "pertinent_targets": sorted(pertinent),
        "excluded_weak_branches": excluded,
        "coverage": coverage,
        "decision_basis": basis,
        "next_checks": next_checks,
    }


@dataclass
class PivotEngine:
    scanner: ScanCallable
    config: PivotConfig = field(default_factory=PivotConfig)
    persist_scan: PersistCallable | None = None
    progress: ProgressCallable | None = None
    clock: Callable[[], float] = time.monotonic
    # Resume: report gia' completati (chiave entita' -> dati report)
    # da un'esecuzione interrotta; quei target non si riscansionano.
    resume_reports: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    # Callback dopo ogni nodo completato (checkpoint su disco).
    on_node: Callable[[Mapping[str, Any], Mapping[str, Any] | None], None] | None = None
    # Ranker IA opzionale: (candidati, contesto) -> proposte pertinenza.
    ai_ranker: Callable[..., Mapping[str, Any]] | None = None

    def _say(self, message: str) -> None:
        if self.progress is not None:
            self.progress(message)

    def _scan_deadline(self, started: float) -> float:
        """Fine scansioni: budget totale meno riserva finalizzazione IA."""
        reserve = max(0.0, float(self.config.finalization_reserve_seconds or 0.0))
        reserve = min(reserve, max(0.0, float(self.config.budget_seconds) - 1.0))
        return started + max(1.0, float(self.config.budget_seconds) - reserve)

    def _entity_timeout(
        self, entity: PivotEntity, started: float, scan_deadline: float,
        now: float | None = None,
    ) -> float:
        """Timeout effettivo dentro il budget totale, con riserva target.

        Il seed non puo' consumare tutto il budget: se la cascata puo'
        scoprire altri target (depth>0, max_targets>1) gli resta al
        massimo il 40% del budget (o seed_timeout se minore), cosi'
        resta tempo reale per i target scoperti e la sintesi finale.
        """
        configured = (
            self.config.seed_timeout if entity.depth == 0
            else (self.config.subdomain_timeout if entity.is_subdomain
                  else self.config.target_timeout)
        )
        remaining = scan_deadline - (self.clock() if now is None else now)
        if remaining <= 0:
            return 0.0
        timeout = remaining if not configured or configured <= 0 else min(
            float(configured), remaining
        )
        if (
            entity.depth == 0 and self.config.depth > 0
            and self.config.max_targets > 1
        ):
            seed_cap = max(5.0, float(self.config.budget_seconds) * 0.4)
            # La riserva vale solo se il budget e' il vincolo reale:
            # con budget enorme seed_timeout resta il tetto.
            timeout = min(timeout, seed_cap)
        return max(0.0, timeout)

    @staticmethod
    def _timeout_partial(
        entity: PivotEntity,
        timeout: float,
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Report parziale sempre persistibile, anche senza snapshot.

        Un target in timeout (es. username lento) non deve sparire:
        nodo partial con motivo, verdetto provvisorio DA VERIFICARE e
        sezioni completate dichiarate.
        """
        data = copy.deepcopy(dict(snapshot)) if snapshot else {}
        data.setdefault("target", entity.value)
        data.setdefault("type", entity.type)
        data.setdefault("target_raw", entity.value)
        data.setdefault("target_normalized", entity.value)
        if not isinstance(data.get("findings"), list):
            data["findings"] = []
        errors = data.get("errors")
        data["errors"] = list(errors) if isinstance(errors, list) else []
        message = (
            f"timeout {timeout:.0f}s: scansione interrotta, "
            "report parziale con le sezioni completate"
        )
        if not any(
            isinstance(item, Mapping) and item.get("source") == "pivot"
            for item in data["errors"]
        ):
            data["errors"].append({"source": "pivot", "message": message})
        if not isinstance(data.get("source_status"), Mapping):
            data["source_status"] = {}
        data["partial"] = True
        data["scan_complete"] = False
        data["partial_reason"] = message
        data["sections_completed"] = sorted(
            (_mapping(data.get("source_status"))).keys()
        )
        data["scan_mode"] = "completa"
        verdict = dict(_mapping(data.get("verdict")))
        if not verdict:
            verdict = {
                "verdict": "DA VERIFICARE",
                "score": 0,
                "reasons": [
                    "scansione interrotta per timeout: copertura "
                    "insufficiente, assenza di segnali non prova pulizia"
                ],
                "signals": [],
                "clean_checks": [],
            }
        verdict["provisional"] = True
        reasons = list(verdict.get("reasons") or [])
        note = "verdetto provvisorio: scansione interrotta per timeout"
        if note not in reasons:
            reasons.append(note)
        verdict["reasons"] = reasons
        data["verdict"] = verdict
        return data

    def _scan_with_timeout(
        self,
        entity: PivotEntity,
        *,
        started: float | None = None,
        scan_deadline: float | None = None,
        partial_sink: Callable[[Mapping[str, Any]], None] | None = None,
        now: float | None = None,
    ) -> Mapping[str, Any]:
        value, entity_type = entity.value, entity.type
        if started is None:
            started = self.clock()
        if scan_deadline is None:
            scan_deadline = self._scan_deadline(started)
        timeout = self._entity_timeout(entity, started, scan_deadline, now=now)
        partial_box: dict[str, Any] = {}
        partial_lock = threading.Lock()
        def _partial(snapshot: Mapping[str, Any]) -> None:
            if snapshot:
                # Copia profonda sotto lock: lo scanner continua a
                # mutare le sue strutture mentre il timeout legge.
                try:
                    copied = copy.deepcopy(dict(snapshot))
                except Exception:
                    copied = dict(snapshot)
                with partial_lock:
                    partial_box["data"] = copied
                if partial_sink is not None:
                    # Il batch parallelo deve poter recuperare lo
                    # snapshot alla deadline totale: prima il nodo
                    # diventava errore e il parziale si perdeva.
                    try:
                        partial_sink(copy.deepcopy(copied))
                    except Exception:
                        pass
        def _partial_data() -> dict[str, Any]:
            with partial_lock:
                data = partial_box.get("data")
                return copy.deepcopy(data) if isinstance(data, dict) else {}
        def _call() -> Mapping[str, Any]:
            import inspect
            try:
                params = list(inspect.signature(self.scanner).parameters.values())
                count = 99 if any(x.kind == inspect.Parameter.VAR_POSITIONAL for x in params) else sum(x.kind in {inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD} for x in params)
            except (TypeError, ValueError):
                count = 2
            if count >= 4: return self.scanner(value, entity_type, _partial, entity)
            if count == 3: return self.scanner(value, entity_type, _partial)
            return self.scanner(value, entity_type)
        if timeout <= 0:
            # Budget gia' esaurito prima di partire: parziale dichiarato,
            # mai una scansione fuori budget.
            return self._timeout_partial(entity, 0.0)
        box: dict[str, Any] = {}
        def _run() -> None:
            try:
                box["result"] = _call()
            except BaseException as exc:  # noqa: BLE001
                box["error"] = exc
        thread = threading.Thread(target=_run, daemon=True, name="osintr-pivot")
        started = self.clock(); thread.start()
        interval = max(0.05, min(float(self.config.progress_interval or 15.0), timeout))
        while thread.is_alive():
            remaining = timeout - (self.clock() - started)
            if remaining <= 0:
                break
            thread.join(min(interval, remaining))
            if thread.is_alive() and self.clock() - started < timeout:
                elapsed = self.clock() - started
                current_partial = _partial_data()
                done = len((_mapping(current_partial.get("source_status")) or {}))
                pending = (_mapping(current_partial.get("performance")) or {}).get("pending_sources") or []
                suffix = f", {done} fonti completate" if done else ""
                if pending:
                    suffix += f"; in attesa: {', '.join(str(x) for x in pending[:4])}"
                suffix += f"; tempo residuo stimato {max(0, timeout-elapsed):.0f}s"
                self._say(f"  [pivot] {value}: scansione in corso da {elapsed:.0f}s/{timeout:.0f}s{suffix}")
        if thread.is_alive():
            self._say(f"  [!] {value}: timeout {timeout:.0f}s, uso report parziale")
            return self._timeout_partial(entity, timeout, _partial_data())
        if "error" in box:
            raise box["error"]
        return box.get("result") or {}

    def run(self, seeds: Sequence[str]) -> dict[str, Any]:
        started = self.clock()
        config = self.config
        queue: list[tuple[tuple[int, ...], int, PivotEntity]] = []
        counter = 0
        visited: set[str] = set()
        queued: set[str] = set()
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        discovered: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        discarded: list[dict[str, Any]] = []
        reports: dict[str, dict[str, Any]] = {}
        type_counts: dict[str, int] = {}
        queued_entities: dict[str, PivotEntity] = {}
        ai_waves: list[dict[str, Any]] = []
        ai_ranked_keys: set[str] = set()
        ai_disabled_reason = ""

        def enqueue(entity: PivotEntity) -> None:
            nonlocal counter
            if entity.key in visited or entity.key in queued:
                # Riscoperta da un altro target (es. socio presente in
                # piu' societa'): sale in coda, e' un collegamento
                # trasversale piu' rilevante dei soci di una sola
                # societa' (v0.18.10: con 75 soci il tetto persone
                # tagliava proprio i soci comuni a tutta la rete).
                current = queued_entities.get(entity.key)
                if current is not None and entity.from_target and \
                        entity.from_target != current.from_target:
                    current.rank = max(-2, current.rank - 1)
                    rediscovery = f"riscoperto da {entity.from_target} ({entity.source})"
                    if rediscovery not in current.context:
                        current.context = current.context + (rediscovery,)
                    # Nuova provenienza = nuova evidenza: la pertinenza
                    # IA precedente e' stale, va riproposta citando anche
                    # la riscoperta trasversale.
                    if current.ai_relevance is not None:
                        current.ai_relevance = None
                        current.ai_rationale = ""
                        current.ai_citations = ()
                        ai_ranked_keys.discard(current.key)
                        # Anche il registro ondate perde la proposta
                        # stale: entities_discovered non la riallinea.
                        for wave in ai_waves:
                            wave["applied"] = [
                                item for item in wave.get("applied") or []
                                if item.get("key") != current.key
                            ]
                    queue[:] = [
                        (item.priority, seq, item)
                        for _, seq, item in queue
                    ]
                    heapq.heapify(queue)
                skipped.append(
                    {**entity.to_dict(), "skip_reason": "gia' scansionato o in coda (anti-ciclo)"}
                )
                return
            # Il tetto per tipo si applica alla selezione, non
            # all'accodamento: cosi' la priorita' (amministratori,
            # riscoperte trasversali) decide chi entra nel tetto.
            queued.add(entity.key)
            queued_entities[entity.key] = entity
            counter += 1
            heapq.heappush(queue, (entity.priority, counter, entity))

        for seed in seeds:
            seed_type = classify_target_details(seed)["type"]
            enqueue(
                PivotEntity(
                    value=str(seed).strip(),
                    type=seed_type,
                    confidence="alta",
                    strength="forte",
                    from_target="",
                    source="seed",
                    reason="target iniziale fornito dall'utente",
                    depth=0,
                )
            )

        # --- Cascata assistita IA (0.18.12) -------------------------
        # Prima di ogni selezione, i candidati nuovi in coda (depth>0,
        # mai i seed) possono ricevere una pertinenza proposta dall'IA.
        # Validazione deterministica qui nel motore: chiave nota,
        # pertinenza 0-100, motivazione presente, citazioni solo tra i
        # riferimenti forniti. Qualsiasi errore/timeout/invalidita':
        # ordine a regole invariato. L'IA non include/esclude nulla.
        def ai_reorder() -> None:
            nonlocal ai_disabled_reason
            if not config.ai_priority or self.ai_ranker is None or ai_disabled_reason:
                return
            pending = [
                entity for _, _, entity in sorted(queue)
                if entity.depth > 0 and entity.key not in ai_ranked_keys
            ][: max(1, int(config.ai_priority_max_candidates))]
            if not pending:
                return
            candidates = [
                {
                    "key": entity.key,
                    **entity.to_dict(),
                    "citation_refs": entity.citation_refs(),
                }
                for entity in pending
            ]
            context = {
                "timeout_seconds": float(config.ai_priority_timeout or 30.0),
                "seeds": [str(seed) for seed in seeds],
                "scanned": [
                    {
                        "target": node.get("target"),
                        "type": node.get("type"),
                        "status": node.get("status"),
                        "verdict": _mapping(node.get("verdict")).get("verdict"),
                    }
                    for node in nodes
                ],
            }
            wave: dict[str, Any] = {
                "wave": len(ai_waves) + 1,
                "candidates": len(pending),
                "applied": [],
                "rejected": [],
            }
            remaining_budget = scan_deadline - self.clock()
            if remaining_budget <= 0:
                return
            timeout = min(
                float(config.ai_priority_timeout or 0), remaining_budget
            )
            box: dict[str, Any] = {}

            def _call_ranker() -> None:
                try:
                    box["result"] = self.ai_ranker(candidates, context)  # type: ignore[misc]
                except BaseException as exc:  # noqa: BLE001
                    box["error"] = exc

            if timeout > 0:

                thread = threading.Thread(
                    target=_call_ranker, daemon=True, name="osintr-ai-cascade"
                )
                thread.start()
                thread.join(timeout)
                if thread.is_alive():
                    wave["status"] = "fallback"
                    wave["error"] = (
                        f"timeout IA {timeout:.1f}s: ordine a regole invariato; "
                        "IA disattivata per il resto della cascata"
                    )
                    ai_disabled_reason = wave["error"]
                    ai_ranked_keys.update(e.key for e in pending)
                    ai_waves.append(wave)
                    self._say(
                        "[pivot IA] timeout: continuo con ordine a regole"
                    )
                    return
            else:
                _call_ranker()
            if "error" in box:
                wave["status"] = "fallback"
                wave["error"] = (
                    f"{type(box['error']).__name__}: {str(box['error'])[:200]}; "
                    "IA disattivata per il resto della cascata"
                )
                ai_disabled_reason = wave["error"]
                ai_ranked_keys.update(e.key for e in pending)
                ai_waves.append(wave)
                self._say("[pivot IA] errore: continuo con ordine a regole")
                return
            result = box.get("result")
            if not isinstance(result, Mapping) or result.get("status") != "ok":
                wave["status"] = "fallback"
                wave["error"] = str(
                    _mapping(result).get("error") or "IA non disponibile"
                )[:300]
                wave["provider"] = _mapping(result).get("provider")
                ai_disabled_reason = wave["error"]
                ai_ranked_keys.update(e.key for e in pending)
                ai_waves.append(wave)
                self._say(
                    "[pivot IA] non disponibile: continuo con ordine a regole"
                )
                return
            wave["status"] = "ok"
            wave["provider"] = result.get("provider")
            wave["model_used"] = result.get("model_used")
            considered = {
                str(k) for k in _values(result.get("considered_keys"))
            } or {e.key for e in pending}
            wave["omitted_candidates"] = len([
                e for e in pending if e.key not in considered
            ])
            ai_ranked_keys.update(
                e.key for e in pending if e.key in considered
            )
            by_key = {entity.key: entity for entity in pending}
            seen: set[str] = set()
            for proposal in _values(result.get("proposals")):
                if not isinstance(proposal, Mapping):
                    continue
                key = str(proposal.get("key") or "")
                entity = by_key.get(key)
                relevance = proposal.get("relevance")
                rationale = re.sub(
                    r"[\x00-\x1f\x7f]+", " ",
                    str(proposal.get("rationale") or ""),
                ).strip()
                raw_citations = proposal.get("citations")
                citations = list(dict.fromkeys(
                    str(ref) for ref in (
                        raw_citations if isinstance(raw_citations, list) else []
                    )
                    if entity is not None and str(ref) in entity.citation_refs()
                ))
                if (
                    entity is None or key in seen
                    or isinstance(relevance, bool)
                    or not isinstance(relevance, (int, float))
                    or float(relevance) != float(relevance)
                    or float(relevance) in {float("inf"), float("-inf")}
                    or not 0 <= float(relevance) <= 100
                    or not rationale or not citations
                ):
                    wave["rejected"].append(
                        {
                            "key": key[:200],
                            "reason": "proposta non valida o citazioni non ammesse",
                        }
                    )
                    continue
                seen.add(key)
                entity.ai_relevance = int(round(float(relevance)))
                entity.ai_rationale = rationale[:500]
                entity.ai_citations = tuple(citations[:5])
                wave["applied"].append(
                    {
                        "key": key,
                        "value": entity.value,
                        "relevance": entity.ai_relevance,
                        "rationale": entity.ai_rationale,
                        "citations": list(entity.ai_citations),
                    }
                )
            if wave["applied"]:
                queue[:] = [
                    (item.priority, seq, item) for _, seq, item in queue
                ]
                heapq.heapify(queue)
                self._say(
                    f"[pivot IA] pertinenza proposta per "
                    f"{len(wave['applied'])}/{len(pending)} candidati "
                    f"({wave.get('provider') or 'IA'}): riordino solo "
                    "dentro le fasce a regole"
                )
            ai_waves.append(wave)

        from ..analysis.concurrency import clamp_workers

        workers = clamp_workers(config.workers)
        scan_deadline = self._scan_deadline(started)
        while queue:
            if len(nodes) >= config.max_targets:
                for _, _, entity in sorted(queue):
                    skipped.append(
                        {**entity.to_dict(), "skip_reason": f"budget target esaurito (max {config.max_targets})"}
                    )
                break
            batch_now = self.clock()
            if batch_now >= scan_deadline:
                for _, _, entity in sorted(queue):
                    skipped.append(
                        {**entity.to_dict(), "skip_reason": f"budget tempo esaurito ({config.budget_seconds:.0f} s)"}
                    )
                break
            ai_reorder()
            # Batch parallelo: si estraggono fino a `workers` entita'
            # in ordine di priorita', si scansionano insieme e i
            # risultati si elaborano in quell'ordine (deterministico).
            batch: list[PivotEntity] = []
            while queue and len(batch) < workers and len(nodes) + len(batch) < config.max_targets:
                _, _, entity = heapq.heappop(queue)
                queued.discard(entity.key)
                queued_entities.pop(entity.key, None)
                if entity.key in visited:
                    continue
                cap = config.type_caps.get(entity.type)
                if cap is not None and type_counts.get(entity.type, 0) >= cap:
                    skipped.append(
                        {**entity.to_dict(),
                         "skip_reason": f"tetto per tipo {entity.type} ({cap}) raggiunto"}
                    )
                    continue
                visited.add(entity.key)
                type_counts[entity.type] = type_counts.get(entity.type, 0) + 1
                batch.append(entity)
            if not batch:
                continue
            for offset, entity in enumerate(batch):
                mode = "sottodominio, scansione completa" if entity.is_subdomain else entity.type
                self._say(
                    f"[pivot {len(nodes) + offset + 1}/{config.max_targets}] {entity.value} "
                    f"[{mode}, profondita' {entity.depth}] — {entity.reason}"
                )

            partial_snapshots: dict[str, dict[str, Any]] = {}
            partial_snapshots_lock = threading.Lock()

            def scan_entity(entity: PivotEntity) -> tuple[PivotEntity, dict[str, Any] | None, str]:
                resumed = self.resume_reports.get(entity.key)
                if resumed is not None:
                    return entity, dict(resumed), "resumed"
                def _sink(snapshot: Mapping[str, Any]) -> None:
                    with partial_snapshots_lock:
                        partial_snapshots[entity.key] = copy.deepcopy(
                            dict(snapshot)
                        )
                try:
                    return entity, dict(self._scan_with_timeout(
                        entity, started=started,
                        scan_deadline=scan_deadline, partial_sink=_sink,
                        now=batch_now,
                    )), ""
                except BaseException as exc:  # un fallimento non blocca la cascata
                    return entity, None, f"{type(exc).__name__}: {exc}"

            if workers == 1 or len(batch) == 1:
                outcomes = [scan_entity(entity) for entity in batch]
            else:
                outcomes_box: list[Any] = [None] * len(batch)
                def _batch(index: int, entity: PivotEntity) -> None:
                    outcomes_box[index] = scan_entity(entity)
                threads = [
                    threading.Thread(target=_batch, args=(i, e), daemon=True,
                                       name="osintr-pivot-batch")
                    for i, e in enumerate(batch)
                ]
                for t in threads: t.start()
                # Deadline di batch dal budget cascata: un thread appeso
                # (timeout scansione disattivato) non blocca il prompt.
                batch_deadline = scan_deadline
                for t in threads:
                    remaining = batch_deadline - self.clock()
                    t.join(max(0.0, remaining))
                outcomes = []
                for index, entity in enumerate(batch):
                    outcome = outcomes_box[index]
                    if outcome is None:
                        # Deadline totale in batch parallelo: nodo
                        # partial persistibile (snapshot se esiste,
                        # altrimenti parziale minimo), mai errore
                        # senza report.
                        with partial_snapshots_lock:
                            snapshot = partial_snapshots.get(entity.key)
                        outcome = (
                            entity,
                            self._timeout_partial(
                                entity,
                                max(0.0, scan_deadline - started),
                                snapshot,
                            ),
                            "",
                        )
                    outcomes.append(outcome)

            for entity, data, error in outcomes:
                node: dict[str, Any] = {
                    "target": entity.value,
                    "type": entity.type,
                    "depth": entity.depth,
                    "confidence": entity.confidence,
                    "strength": entity.strength,
                    "from_target": entity.from_target,
                    "source": entity.source,
                    "reason": entity.reason,
                    "scan_mode": "completa",
                    "is_subdomain": entity.is_subdomain,
                }
                if entity.ai_relevance is not None:
                    node["ai_relevance"] = entity.ai_relevance
                    node["ai_rationale"] = entity.ai_rationale
                    node["ai_citations"] = list(entity.ai_citations)
                if data is None:
                    node["status"] = "error"
                    node["error"] = error
                    nodes.append(node)
                    self._say(f"  [!] {entity.value}: scansione fallita, continuo con gli altri target")
                    if self.on_node is not None:
                        self.on_node(node, None)
                    continue
                if data.get("error"):
                    node["status"] = "error"
                    node["error"] = str(data["error"])
                    nodes.append(node)
                    if self.on_node is not None:
                        self.on_node(node, None)
                    continue
                node["status"] = "partial" if data.get("partial") else "ok"
                if data.get("partial"):
                    node["partial_reason"] = str(data.get("partial_reason") or "report parziale")
                if error == "resumed":
                    node["resumed"] = True
                    self._say(f"  [resume] {entity.value}: report gia' completato, non riscansionato")
                node["verdict"] = _mapping(data.get("verdict")) or None
                if self.persist_scan is not None and error != "resumed":
                    try:
                        persisted = self.persist_scan(entity.value, data)
                        if isinstance(persisted, Mapping):
                            for key in ("report_json", "report_txt"):
                                if key in persisted:
                                    node[key] = persisted[key]
                    except Exception as exc:
                        node["persist_error"] = f"{type(exc).__name__}: {exc}"
                nodes.append(node)
                reports[entity.value] = data
                if self.on_node is not None:
                    self.on_node(node, data)

                children, child_discarded = extract_entities_detailed(
                    data, entity.value, entity.type,
                    context_targets=entity.context,
                )
                for item in child_discarded:
                    discarded.append({**item, "depth": entity.depth + 1})
                for child in children:
                    child.depth = entity.depth + 1
                    child.context = entity.context + (entity.value,)
                    discovered.append(child.to_dict())
                    edges.append(
                        {
                            "from": entity.value,
                            "to": child.value,
                            "to_type": child.type,
                            "confidence": child.confidence,
                            "strength": child.strength,
                            "source": child.source,
                            "reason": child.reason,
                        }
                    )
                    if child.depth > config.depth:
                        skipped.append(
                            {**child.to_dict(), "skip_reason": f"oltre la profondita' massima ({config.depth})"}
                        )
                    else:
                        enqueue(child)

        # entities_discovered nasce prima del ranking IA: riallinea i
        # campi IA finali per chiave, cosi' JSON/report non restano stale.
        ai_by_key = {}
        for wave in ai_waves:
            for applied in wave.get("applied") or []:
                ai_by_key[str(applied.get("key"))] = applied
        for item in discovered:
            applied = ai_by_key.get(
                entity_key(str(item.get("type") or ""), str(item.get("value") or ""))
            )
            if applied:
                item["ai_relevance"] = applied.get("relevance")
                item["ai_rationale"] = applied.get("rationale")
                item["ai_citations"] = list(applied.get("citations") or [])
        correlations = find_correlations(reports, min_shared=2) if len(reports) >= 2 else []
        for node in nodes:
            if node.get("is_subdomain") and node.get("from_target") in reports and node.get("target") in reports:
                correlations.append({"type":"Sottodominio","value":str(node["from_target"]),"strength":"weak","targets":[str(node["from_target"]),str(node["target"])],"sources":[str(node.get("source") or "pivot")],"reason":"relazione DNS/sottodominio osservata: infrastruttura collegata, non prova di stessa proprieta' o gestione"})
        from ..optional_libs import graph_centrality

        centrality = graph_centrality(
            [str(node["target"]) for node in nodes],
            [
                (str(edge["from"]), str(edge["to"]))
                for edge in edges
                if any(node["target"] == edge["to"] for node in nodes)
            ],
        )
        result = {
            "mode": "pivot",
            "seeds": [str(seed) for seed in seeds],
            "config": {
                "depth": config.depth,
                "max_targets": config.max_targets,
                "budget_seconds": config.budget_seconds,
                "target_timeout": config.target_timeout,
                "seed_timeout": config.seed_timeout,
                "subdomain_timeout": config.subdomain_timeout,
                "workers": config.workers,
                "type_caps": dict(config.type_caps),
                "ai_priority": bool(config.ai_priority and self.ai_ranker),
                "finalization_reserve_seconds": config.finalization_reserve_seconds,
                "case_ref": config.case_ref,
            },
            "ai_priority": {
                "enabled": bool(config.ai_priority and self.ai_ranker),
                "mode": (
                    "l'IA propone pertinenza e motivazioni citate; le "
                    "regole decidono inclusione, tetti, budget, score e "
                    "verdetto; riordino solo dentro fasce deterministiche"
                ),
                "waves": ai_waves,
                "applied_total": sum(
                    len(wave.get("applied") or []) for wave in ai_waves
                ),
                "disabled_reason": ai_disabled_reason or None,
            },
            "elapsed_seconds": round(self.clock() - started, 1),
            "case_ref": config.case_ref,
            "nodes": nodes,
            "edges": edges,
            "entities_discovered": discovered,
            "skipped": skipped,
            "discarded_entities": discarded,
            "queue_stats": _queue_stats(nodes, discovered, skipped, discarded),
            "correlations": correlations,
            "graph_centrality": centrality,
            "network_verdict": network_verdict(nodes, correlations, skipped),
            "stats": {
                "scanned_ok": sum(1 for n in nodes if n["status"] == "ok"),
                "scanned_partial": sum(1 for n in nodes if n["status"] == "partial"),
                "scanned_error": sum(1 for n in nodes if n["status"] == "error"),
                "discovered": len(discovered),
                "skipped": len(skipped),
                "discarded": len(discarded),
                "queued_or_scanned": len(nodes),
            },
        }
        # Sintesi esecutiva/timeline/entita' dai soli dati gia' raccolti.
        from ..analysis.executive import build_executive_summary, resolve_entities
        from ..analysis.timeline_extract import extract_timeline, merge_timelines
        timeline = merge_timelines(*[extract_timeline(report) for report in reports.values()])
        findings = []
        for target, report in reports.items():
            # Punti reali dal verdetto: i finding persistiti non li
            # portano, i contributi si'. Senza, le prove chiave
            # executive erano evidenze generiche a punti nulli e i
            # segnali che hanno mosso il punteggio sparivano (v48).
            verdict = _mapping(report.get("verdict"))
            breakdown = _mapping(verdict.get("score_breakdown"))
            contributions = [
                item for item in _values(breakdown.get("finding_contributions"))
                if isinstance(item, Mapping)
            ]
            points_by_code = {
                str(item.get("code") or ""): item.get("counted_points")
                for item in contributions
            }
            seen_codes: set[str] = set()
            for key in ("findings", "site_findings"):
                for item in _values(report.get(key)):
                    if isinstance(item, Mapping):
                        entry = {"target": target, **dict(item)}
                        code = str(entry.get("code") or "")
                        seen_codes.add(code)
                        if entry.get("points") is None and code in points_by_code:
                            entry["points"] = points_by_code[code]
                        findings.append(entry)
            reasons = [str(r) for r in _values(verdict.get("reasons"))]
            for item in contributions:
                code = str(item.get("code") or "")
                points = item.get("counted_points")
                if not code or code in seen_codes:
                    continue
                try:
                    points_value = float(points)
                except (TypeError, ValueError):
                    continue
                if points_value <= 0:
                    continue
                detail = next(
                    (r for r in reasons if code.casefold() in r.casefold()),
                    "",
                ) or str(item.get("duplicate_or_cap_reason") or "") or (
                    f"contributo al verdetto: {points_value:.0f} punti "
                    f"(gruppo {item.get('group') or 'finding'})"
                )
                findings.append({
                    "target": target,
                    "code": code,
                    "severity": "medium" if points_value >= 8 else "low",
                    "confidence": "medium",
                    "points": points,
                    "detail": detail,
                    "source": str(item.get("group") or "verdetto"),
                    "basis": str(item.get("group") or "verdetto"),
                })
        result["timeline"] = timeline
        result["entity_resolution"] = resolve_entities(correlations)
        result["executive"] = build_executive_summary({
            "cover": {"case_ref": config.case_ref, "generated_at": ""},
            "verdict_summary": {"counts": {}, "network_verdict": result["network_verdict"]},
            "targets": [
                {
                    "target": node.get("target"), "scanned": node.get("status") in {"ok", "partial"},
                    "score": _mapping(node.get("verdict")).get("score"),
                    "reasons": _values(_mapping(node.get("verdict")).get("reasons")),
                }
                for node in nodes
            ],
            "findings": findings,
            "findings_total": len(findings),
            "correlations": correlations,
            "timeline": timeline,
            "timeline_total": len(timeline),
            "coverage": [],
            "errors": [
                {"target": node.get("target"), "source": "pivot", "message": node.get("error") or node.get("status")}
                for node in nodes if node.get("status") == "error"
            ],
        })
        return result


def _queue_stats(nodes, discovered, skipped, discarded) -> dict[str, Any]:
    """Conteggi coda per tipo/motivo: nessun salto o scarto silenzioso."""

    def by_type(items):
        counts: dict[str, int] = {}
        for item in items:
            kind = str(item.get("type") or "sconosciuto")
            counts[kind] = counts.get(kind, 0) + 1
        return dict(sorted(counts.items()))

    def by_reason(items, key):
        counts: dict[str, int] = {}
        for item in items:
            reason = str(item.get(key) or "motivo non dichiarato")
            counts[reason] = counts.get(reason, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    return {
        "scanned_by_type": by_type(nodes),
        "discovered_by_type": by_type(discovered),
        "skipped_by_type": by_type(skipped),
        "discarded_by_type": by_type(discarded),
        "skip_reasons": by_reason(skipped, "skip_reason"),
        "discard_reasons": by_reason(discarded, "discard_reason"),
    }


def render_pivot_tree(result: Mapping[str, Any]) -> str:
    """Albero testuale dei pivot: chi ha generato chi, perche', verdetto."""

    nodes = [n for n in _values(result.get("nodes")) if isinstance(n, Mapping)]
    children: dict[str, list[Mapping[str, Any]]] = {}
    roots: list[Mapping[str, Any]] = []
    for node in nodes:
        parent = str(node.get("from_target") or "")
        if parent:
            children.setdefault(parent, []).append(node)
        else:
            roots.append(node)

    lines: list[str] = []

    def verdict_text(node: Mapping[str, Any]) -> str:
        if node.get("status") == "error":
            return "ERRORE scansione"
        verdict = _mapping(node.get("verdict"))
        if not verdict:
            return "verdetto n/d"
        return f"{verdict.get('verdict', 'n/d')} {verdict.get('score', '')}".strip()

    def walk(node: Mapping[str, Any], prefix: str, is_last: bool, seen: set[str]) -> None:
        branch = "└── " if is_last else "├── "
        lines.append(
            f"{prefix}{branch}{node.get('target')} [{node.get('type')}] "
            f"— {verdict_text(node)}"
        )
        reason = str(node.get("reason") or "")
        if reason and node.get("from_target"):
            lines.append(f"{prefix}{'    ' if is_last else '│   '}    perche': {reason}")
        if node.get("ai_relevance") is not None:
            lines.append(
                f"{prefix}{'    ' if is_last else '│   '}    "
                f"priorita' IA {node.get('ai_relevance')}/100: "
                f"{node.get('ai_rationale') or 'motivazione citata nel JSON'}"
            )
        key = str(node.get("target"))
        if key in seen:
            return
        seen.add(key)
        kids = children.get(key, [])
        for index, kid in enumerate(kids):
            walk(kid, prefix + ("    " if is_last else "│   "), index == len(kids) - 1, seen)

    for index, root in enumerate(roots):
        walk(root, "", index == len(roots) - 1, set())

    network = _mapping(result.get("network_verdict"))
    lines.append("")
    lines.append(
        f"VERDETTO DI RETE: {network.get('verdict', 'n/d')} "
        f"(punteggio {network.get('score', 'n/d')})"
    )
    for reason in _values(network.get("reasons")):
        lines.append(f"  - {reason}")
    if network.get("decision_basis"):
        lines.append(f"Base della decisione: {network.get('decision_basis')}")
    coverage = _mapping(network.get("coverage"))
    if coverage:
        lines.append(
            "Copertura pertinente: "
            f"{coverage.get('complete_ok', 0)}/{coverage.get('pertinent_total', 0)} "
            "scansioni complete con verdetto"
            + (
                f"; incomplete: {', '.join(str(x) for x in _values(coverage.get('incomplete_targets'))[:8])}"
                if coverage.get("incomplete_targets") else ""
            )
        )
    next_checks = _values(network.get("next_checks"))
    if next_checks:
        lines.append("Prossime verifiche:")
        lines.extend(f"  - {item}" for item in next_checks)
    ai_priority = _mapping(result.get("ai_priority"))
    if ai_priority.get("enabled"):
        lines.append(
            "Cascata IA: "
            f"{ai_priority.get('applied_total', 0)} priorita' citate applicate "
            f"in {len(_values(ai_priority.get('waves')))} ondate; "
            "inclusione/tetti/verdetto restano a regole"
            + (
                f"; disattivata dopo fallback: {ai_priority.get('disabled_reason')}"
                if ai_priority.get("disabled_reason") else ""
            )
        )
    stats = _mapping(result.get("stats"))
    lines.append(
        f"Target scansionati: {stats.get('scanned_ok', 0)} ok, "
        f"{stats.get('scanned_partial', 0)} parziali, "
        f"{stats.get('scanned_error', 0)} errori; entita' scoperte "
        f"{stats.get('discovered', 0)}, saltate {stats.get('skipped', 0)}, "
        f"scartate in estrazione {stats.get('discarded', 0)} "
        "(dettaglio e motivi sotto e nel JSON pivot)."
    )
    skipped = [i for i in _values(result.get("skipped")) if isinstance(i, Mapping)]
    if skipped:
        lines.append("")
        lines.append(f"SALTATI IN CODA ({len(skipped)}), con motivo:")
        for item in skipped:
            lines.append(
                f"  - {item.get('value')} [{item.get('type')}] da "
                f"{item.get('from_target') or 'seed'} ({item.get('source')}): "
                f"{item.get('skip_reason')}"
            )
    discarded = [
        i for i in _values(result.get("discarded_entities"))
        if isinstance(i, Mapping)
    ]
    if discarded:
        lines.append("")
        lines.append(f"SCARTATI IN ESTRAZIONE ({len(discarded)}), con motivo:")
        grouped: dict[str, list[Mapping[str, Any]]] = {}
        for item in discarded:
            grouped.setdefault(str(item.get("discard_reason") or ""), []).append(item)
        for reason, items in grouped.items():
            values = ", ".join(
                f"{i.get('value')} [{i.get('type')}]" for i in items
            )
            lines.append(f"  - {reason}: {values}")
    top = _values(_mapping(result.get("graph_centrality")).get("top"))
    if top:
        hub = _mapping(top[0])
        lines.append(
            f"Nodo piu' collegato (centralita' {hub.get('degree')}): "
            f"{hub.get('node')} — aiuto di lettura del grafo, non prova di legame."
        )
    lines.append(
        "Nota: un collegamento nel grafo indica provenienza dei dati, non "
        "prova di stesso proprietario o di illecito; le persone restano "
        "soggette a omonimia."
    )
    return "\n".join(lines)


__all__ = [
    "DEFAULT_TYPE_CAPS",
    "PivotConfig",
    "PivotEngine",
    "PivotEntity",
    "entity_key",
    "extract_entities",
    "extract_entities_detailed",
    "is_infra_domain",
    "network_verdict",
    "render_pivot_tree",
]
