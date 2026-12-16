"""Pure fingerprint extraction and multi-target correlation.

The correlation engine consumes persisted scan dictionaries only.  It does not
perform network access, read configuration, or depend on either historical
runtime.  Legacy result keys are intentionally accepted alongside the T19/T20
envelope so the same implementation can be used during the migration window.
"""

from __future__ import annotations

from collections import defaultdict
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from ..domain.correlations import Correlation, CorrelationIndex
from .company_people import company_people_from_registry


REVERSE_IP_SIGNAL_THRESHOLD = 15
GENERIC_INFRA_KEYWORDS = (
    "cloudflare",
    "amazon",
    "aws",
    "google",
    "microsoft",
    "azure",
    "namecheap",
    "godaddy",
    "ovh",
    "digitalocean",
    "wix",
    "squarespace",
    "fastly",
    "akamai",
    "sedo",
    "bodis",
    "trellian",
    "above.com",
    "parkingcrew",
    "dan.com",
    "parklogic",
    "namesilo",
)
UBIQUITOUS_FREE_CAS = ("let's encrypt", "zerossl", "cloudflare inc")
GENERIC_WHOIS_EMAIL_PATTERNS = (
    r"^abuse@",
    r"^mail-abuse@",
    r"^cert@cert\.br$",
    r"@markmonitor\.com$",
    r"@domainsbyproxy\.com$",
    r"whoisguard",
    r"@ripn\.net$",
)


def is_generic_whois_email(email: str) -> bool:
    """Return whether an address is boilerplate registrar/registry contact."""

    return any(
        re.search(pattern, email, re.IGNORECASE)
        for pattern in GENERIC_WHOIS_EMAIL_PATTERNS
    )


def is_generic_infra(value: object) -> bool:
    """Return whether an ISP or issuer is common shared infrastructure."""

    text = str(value or "").lower()
    return bool(text) and any(keyword in text for keyword in GENERIC_INFRA_KEYWORDS)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _values(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return []


def _add(
    fingerprints: list[tuple[str, str, str]],
    kind: str,
    value: Any,
    source: str = "report di scansione",
) -> None:
    if value is None:
        return
    text = str(value).strip()
    if text:
        fingerprints.append((kind, text, source))


def _normalize_company_id(value: Any) -> str:
    return re.sub(r"\D", "", str(value or ""))


def _normalize_address(value: Any) -> str:
    text = re.sub(r"[^A-Z0-9]+", " ", str(value or "").upper())
    return re.sub(r"\s+", " ", text).strip()


def _host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        host = urlsplit(text if "://" in text else f"https://{text}").hostname or ""
    except ValueError:
        return ""
    return host.removeprefix("www.").rstrip(".")


def _person_name(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value).strip()).upper()


def normalize_phone(value: Any) -> str:
    """Normalizza un numero di telefono per il confronto.

    Toglie ``+``, spazi, trattini, punti e parentesi; restano solo cifre.
    """

    return re.sub(r"\D", "", str(value or ""))


def canonical_phone(value: Any) -> str:
    """Forma canonica di un telefono brasiliano (o del numero dato).

    ``+558540000001`` e ``8540000001`` (la forma registrata in
    ``ddd_telefone_1`` dei registri CNPJ) diventano entrambi
    ``558540000001``: i numeri di 13 cifre con prefisso 55 restano tali,
    i numeri di 10 cifre (DDD + fisso) o 11 cifre (DDD + cellulare)
    ricevono il prefisso 55. I numeri segnaposto (tutti zeri o tutte
    cifre uguali), quelli con meno di 8 cifre e quelli che restano vuoti
    dopo aver tolto gli zeri iniziali non sono identificativi affidabili
    e restituiscono ``""``. L'euristica del prefisso 55 vale per i
    registri brasiliani usati da questo strumento.
    """

    digits = normalize_phone(value).lstrip("0")
    if not digits or len(set(digits)) == 1 or len(digits) < 8:
        return ""
    if len(digits) == 13 and digits.startswith("55"):
        return digits
    if len(digits) in (10, 11):
        return "55" + digits
    return digits


def registry_phones(data: Mapping[str, Any]) -> set[str]:
    """Numeri di telefono dai campi dei registri (CNPJ e simili).

    Legge ``telefone_1``, ``ddd_telefone_1`` e campi analoghi da
    ``company_registry`` e da ``raw_sources`` (``brasilapi_cnpj`` e
    simili) e restituisce l'insieme delle forme canoniche.
    """

    found: set[str] = set()
    containers: list[Any] = [data]
    registry = data.get("company_registry")
    if isinstance(registry, Mapping):
        containers.append(registry)
    raw = data.get("raw_sources")
    if isinstance(raw, Mapping):
        containers.extend(v for v in raw.values() if isinstance(v, Mapping))
    for container in containers:
        for key, value in container.items():
            lowered = str(key).lower()
            if "telefone" in lowered or "phone" in lowered or lowered in {"tel", "tel1", "tel2"}:
                values = value if isinstance(value, (list, tuple)) else [value]
                for item in values:
                    if isinstance(item, str) and item.strip():
                        canonical = canonical_phone(item)
                        if canonical:
                            found.add(canonical)
    return found


def _company_ids(section: Mapping[str, Any], strong: list[tuple[str, str, str]], source: str = "contenuto sito") -> None:
    ids = _mapping(section.get("company_ids_found"))
    if not ids and ("cnpj" in section or "piva" in section):
        ids = section
    for value in _values(ids.get("cnpj")):
        _add(strong, "CNPJ", _normalize_company_id(value), source)
    for value in _values(ids.get("piva")):
        _add(strong, "Partita IVA", re.sub(r"\s+", "", str(value)).upper(), source)


def _contact_values(section: Mapping[str, Any], strong: list[tuple[str, str, str]], source: str = "contenuto sito") -> None:
    for value in _values(section.get("emails_found")):
        _add(strong, "Email nel sito", str(value).lower(), source)
    for value in _values(section.get("phones_found")):
        canonical = canonical_phone(value)
        if canonical:
            _add(strong, "Telefono", canonical, "target fornito")
    crypto = _mapping(section.get("crypto_addresses_found"))
    for chain, addresses in crypto.items():
        for address in _values(addresses):
            _add(strong, f"Wallet {chain}", address, source)


def _partners(section: Mapping[str, Any], administrators_only: bool = False) -> list[str]:
    names: list[str] = []
    for person in company_people_from_registry(section):
        if person.get("subject_type") == "persona_giuridica":
            continue
        if administrators_only and person.get("role_category") not in {
            "amministratore", "socio_amministratore",
        }:
            continue
        names.append(_person_name(person["name"]))
    return names


def _administrators(section: Mapping[str, Any]) -> list[str]:
    return _partners(section, administrators_only=True)


def _company_person_kind(person: Mapping[str, Any]) -> str:
    category = person.get("role_category")
    former = bool(person.get("former"))
    if category in {"amministratore", "socio_amministratore"}:
        return "Ex amministratore societario" if former else "Amministratore societario"
    if category == "rappresentante_legale":
        return "Ex rappresentante legale societario" if former else "Rappresentante legale societario"
    if category == "socio":
        return "Ex socio societario" if former else "Socio societario"
    return "Soggetto societario collegato"


def _append_person_fingerprints(
    weak: list[tuple[str, str, str]], kind: str, name: Any, source: str = "report di scansione"
) -> None:
    if name:
        normalized = _person_name(name)
        _add(weak, kind, normalized, source)
        _add(weak, "Nome persona", normalized, source)


def extract_fingerprints_with_provenance(
    target: str, data: Mapping[str, Any]
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Extract strong and weak identifiers from one persisted scan.

    Names from WHOIS, company officers, and person targets remain weak.  This
    is the explicit homonymy safeguard from the historical implementation.
    """

    strong: list[tuple[str, str, str]] = []
    weak: list[tuple[str, str, str]] = []

    whois = _mapping(data.get("whois"))
    whois_raw = str(whois.get("raw") or "")
    if whois_raw:
        for match in re.finditer(r"(?im)^(?:owner|person):\s*(.+)$", whois_raw):
            name = match.group(1).strip()
            if name and not re.search(
                r"redact|privacy|not disclosed|withheld|\[.*\]", name, re.IGNORECASE
            ):
                _append_person_fingerprints(weak, "WHOIS owner/person", name, "WHOIS")
        for email in re.findall(
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", whois_raw
        ):
            if not is_generic_whois_email(email):
                _add(strong, "Email nel WHOIS", email.lower(), "WHOIS")

    ip_info = _mapping(data.get("ip_info"))
    ip = ip_info.get("resolved_ip") or ip_info.get("ip")
    isp = ip_info.get("isp") or ip_info.get("org") or ""
    if ip:
        _add(weak if is_generic_infra(isp) else strong, "IP", ip, "infrastruttura IP")

    rdns = _mapping(data.get("reverse_dns"))
    ptr = rdns.get("ptr_hostname")
    if ptr and str(ptr) != str(ip):
        _add(weak, "Reverse DNS hostname", ptr, "reverse DNS")

    ssl_data = _mapping(data.get("ssl")) or _mapping(data.get("tls"))
    issuer = _mapping(ssl_data.get("issuer"))
    issuer_org = issuer.get("organizationName") or issuer.get("organization")
    if (
        issuer_org
        and not is_generic_infra(issuer_org)
        and str(issuer_org).lower() not in UBIQUITOUS_FREE_CAS
    ):
        _add(weak, "SSL issuer org", issuer_org, "certificato TLS")

    for section_name, source in (
        ("http_fingerprint", "homepage"),
        ("additional_pages", "pagine aggiuntive del sito"),
        ("web_fingerprint", "fingerprint sito"),
        ("archived_homepage", "homepage archiviata"),
    ):
        section = _mapping(data.get(section_name))
        _company_ids(section, strong, source)
        _contact_values(section, strong, source)
        host = _host(section.get("final_url") or section.get("original_url"))
        if host:
            _add(strong, "Dominio", host, source)

    # Esposizioni/fingerprint (0.10.0): ID analytics condivisi =
    # correlazione FORTE (stesso account di misurazione); favicon e
    # stack comuni = DEBOLI (template/CDN diffusi).
    fingerprint = _mapping(_mapping(data.get("exposures")).get("fingerprint"))
    for kind, values in _mapping(fingerprint.get("analytics_ids")).items():
        for value in _values(values):
            _add(strong, f"Analytics ID ({kind})", value, "fingerprint sito")
    if fingerprint.get("favicon_sha256"):
        _add(weak, "Favicon SHA-256", fingerprint["favicon_sha256"], "fingerprint sito")
    for tech in _values(fingerprint.get("stack")):
        _add(weak, "Stack tecnologico", tech, "fingerprint sito")

    # T19 source adapters expose provider data directly rather than through
    # the historical ``http_fingerprint`` wrapper.
    _company_ids(_mapping(data.get("company_ids_found")), strong, "contenuto sito")
    _contact_values(data, strong, "report di scansione")

    # Registro societario completo: ragione sociale/nome commerciale,
    # soci (deboli per omonimia), indirizzo (debole: uffici condivisi),
    # email/telefono/dominio (forti), CNPJ/PIVA normalizzati.
    registry_sections: list[tuple[Mapping[str, Any], str]] = []
    for section_name in ("company_registry", "portugal_registry"):
        section = _mapping(data.get(section_name))
        if section and section.get("found", True) is not False:
            registry_sections.append((section, "registro societario"))
    raw_sources = _mapping(data.get("raw_sources"))
    for raw_name in ("brasilapi_cnpj", "company_registry", "portugal_registry"):
        section = _mapping(raw_sources.get(raw_name))
        if section:
            registry_sections.append((section, "registro societario (dati grezzi)"))
    discovered = _mapping(data.get("discovered_company_analysis"))
    for kind in ("cnpj", "piva"):
        for identifier, info in _mapping(discovered.get(kind)).items():
            info_map = _mapping(info)
            _add(
                strong,
                "CNPJ" if kind == "cnpj" else "Partita IVA",
                _normalize_company_id(identifier) if kind == "cnpj" else re.sub(r"\s+", "", str(identifier)).upper(),
                "societa' scoperta dal sito",
            )
            registry = _mapping(info_map.get("registry"))
            if registry and not registry.get("error"):
                registry_sections.append((registry, "registro societario della societa' scoperta dal sito"))
    for section, source in registry_sections:
        if section.get("cnpj"):
            _add(strong, "CNPJ", _normalize_company_id(section.get("cnpj")), source)
        for key in ("razao_social", "name", "denominacao", "company_name"):
            value = section.get(key)
            if isinstance(value, str) and len(value.split()) >= 2:
                _add(weak, "Ragione sociale", _person_name(value), source)
        for key in ("nome_fantasia", "trade_name"):
            value = section.get(key)
            if isinstance(value, str) and len(value.strip()) >= 3:
                _add(weak, "Nome commerciale", _person_name(value), source)
        for person in company_people_from_registry(section, source=source):
            if person.get("subject_type") == "persona_giuridica":
                if person.get("company_id"):
                    _add(strong, "CNPJ", person["company_id"], source)
                continue
            _append_person_fingerprints(
                weak, _company_person_kind(person), person["name"], source
            )
        for key in ("telefone", "telefone_1", "ddd_telefone_1", "ddd_telefone_2", "phone"):
            canonical = canonical_phone(section.get(key))
            if canonical:
                _add(strong, "Telefono", canonical, source)
        email = section.get("email")
        if isinstance(email, str) and "@" in email and not is_generic_whois_email(email):
            _add(strong, "Email nel sito", email.lower(), source)
        address = section.get("endereco") or section.get("address")
        if not address:
            address = ", ".join(
                str(section.get(key)).strip()
                for key in ("logradouro", "numero", "bairro", "municipio", "uf", "cep")
                if section.get(key) not in (None, "")
            )
        normalized_address = _normalize_address(address)
        # Indirizzo utile solo se specifico (via + numero/citta'/CAP).
        if len(normalized_address.split()) >= 4 and any(ch.isdigit() for ch in normalized_address):
            _add(weak, "Indirizzo societario", normalized_address, source)
        for key in ("website", "homepage", "url", "domain", "site"):
            host = _host(section.get(key))
            if host and "." in host:
                _add(strong, "Dominio", host, source)
    for raw_person in _values(data.get("linked_people")):
        person_map = _mapping(raw_person)
        name = person_map.get("name")
        if name:
            from .company_people import classify_company_role

            category = person_map.get("role_category") or classify_company_role(
                person_map.get("relation") or person_map.get("role")
            )
            former = (
                person_map.get("status") == "cessato_dichiarato"
                or str(person_map.get("relation") or "").casefold().startswith("ex ")
            )
            _append_person_fingerprints(
                weak,
                _company_person_kind(
                    {"role_category": category, "former": former}
                ),
                name,
                "registro societario",
            )

    # I telefoni registrati (es. ddd_telefone_1 nei dati CNPJ) sono
    # identificativi forti: collegano il target telefono alle società.
    for phone in registry_phones(data):
        _add(strong, "Telefono", phone, "registro societario")

    for wallet in _values(data.get("wallets")):
        wallet_data = _mapping(wallet)
        family = wallet_data.get("family") or wallet_data.get("chain") or "blockchain"
        for address in _values(wallet_data.get("addresses")):
            _add(strong, f"Wallet {family}", address, "report wallet")
        for address in (wallet_data.get("address"),):
            _add(strong, f"Wallet {family}", address, "report wallet")
    for snapshot in _values(data.get("wallet_snapshots")):
        snapshot_data = _mapping(snapshot)
        address = snapshot_data.get("address")
        family = (
            snapshot_data.get("family") or snapshot_data.get("chain") or "blockchain"
        )
        _add(strong, f"Wallet {family}", address, "report wallet")

    target_info = _mapping(data.get("target_info"))
    target_type = str(data.get("type") or target_info.get("class") or "")
    if target_type == "email":
        _add(strong, "Email target", target.lower(), "target fornito")
    elif target_type == "phone":
        canonical = canonical_phone(target)
        if canonical:
            _add(strong, "Telefono", canonical, "target fornito")
    elif target_type == "person":
        _append_person_fingerprints(weak, "Persona target", target, "target fornito")
    elif target_type == "company_name":
        # Marchio/nome societa': collegamento debole (omonimia marchi),
        # confrontabile con ragione sociale e nome commerciale di registro.
        _add(weak, "Ragione sociale", _person_name(target), "target fornito")
        _add(weak, "Nome commerciale", _person_name(target), "target fornito")
    elif target_type in {"cnpj", "piva", "nif_pt"}:
        _add(strong, "CNPJ" if target_type == "cnpj" else "Partita IVA" if target_type == "piva" else target_type.upper(), _normalize_company_id(target) if target_type == "cnpj" else re.sub(r"\s+", "", target).upper(), "target fornito")
    elif target_type == "domain":
        host = _host(target)
        if host:
            _add(strong, "Dominio", host, "target fornito")
    elif target_type == "iban":
        _add(strong, "IBAN target", re.sub(r"\s+", "", target).upper(), "target fornito")
    elif target_type == "wallet_tron":
        _add(strong, "Wallet TRON target", target, "target fornito")
    elif target_type == "wallet_blockchain":
        _add(strong, "Wallet EVM target", target.lower(), "target fornito")

    # A duplicate provider field must not inflate the semantics of one target.
    return list(dict.fromkeys(strong)), list(dict.fromkeys(weak))


def extract_fingerprints(
    target: str, data: Mapping[str, Any]
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    strong, weak = extract_fingerprints_with_provenance(target, data)
    return (
        list(dict.fromkeys((kind, value) for kind, value, _ in strong)),
        list(dict.fromkeys((kind, value) for kind, value, _ in weak)),
    )


def build_correlation_index(
    reports: Mapping[str, Mapping[str, Any]],
) -> tuple[dict[tuple[str, str], set[str]], dict[tuple[str, str], str]]:
    """Build the historical fingerprint index and strength map."""

    index, strength, _ = _build_correlation_index_with_provenance(reports)
    return index, strength


def _build_correlation_index_with_provenance(reports):
    index: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
    strength: dict[tuple[str, str], str] = {}
    provenance: defaultdict[tuple[str, str], defaultdict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    for target, data in reports.items():
        strong, weak = extract_fingerprints_with_provenance(target, data)
        for kind, value, source in strong:
            fingerprint = (kind, value)
            index[fingerprint].add(target)
            strength[fingerprint] = "strong"
            provenance[fingerprint][target].add(source)
        for kind, value, source in weak:
            fingerprint = (kind, value)
            index[fingerprint].add(target)
            strength.setdefault(fingerprint, "weak")
            provenance[fingerprint][target].add(source)
    return dict(index), strength, provenance


def correlation_index(
    reports: Mapping[str, Mapping[str, Any]], min_shared: int = 2
) -> CorrelationIndex:
    """Return the immutable domain representation of shared fingerprints."""

    index, strength = build_correlation_index(reports)
    correlations = find_correlations(reports, min_shared=min_shared)
    return CorrelationIndex(
        tuple(
            Correlation(
                type=item["type"],
                value=item["value"],
                targets=tuple(item["targets"]),
                strength=item["strength"],
                sources=tuple(item.get("sources") or ()),
                metadata={"review": item.get("review"), "review_status": "provisional", "identity_assertion": False},
            )
            for item in correlations
        ),
        by_target={},
    )


def _names_by_target(
    reports: Mapping[str, Mapping[str, Any]],
) -> dict[str, set[str]]:
    """Nomi persona/societa' per target, per candidati nome-simile."""

    names: dict[str, set[str]] = {}
    for target, data in reports.items():
        _, weak = extract_fingerprints(target, data)
        collected = {
            value
            for kind, value in weak
            if kind in {"Nome persona", "WHOIS owner/person", "Amministratore societario", "Ex amministratore societario", "Rappresentante legale societario", "Ex rappresentante legale societario", "Socio societario", "Ex socio societario", "Soggetto societario collegato", "Persona target", "Ragione sociale"}
        }
        for section_name in ("company_registry", "portugal_registry"):
            section = _mapping(data.get(section_name))
            for key in ("razao_social", "nome", "name", "denominacao", "company_name"):
                value = section.get(key)
                if isinstance(value, str) and len(value.split()) >= 2:
                    collected.add(_person_name(value))
        if collected:
            names[target] = collected
    return names


_PERSON_CORRELATION_PRIORITY = {
    "Amministratore societario": 0,
    "Rappresentante legale societario": 1,
    "Socio societario": 2,
    "Ex amministratore societario": 3,
    "Ex rappresentante legale societario": 4,
    "Ex socio societario": 5,
    "Soggetto societario collegato": 6,
    "WHOIS owner/person": 7,
    "Persona target": 8,
    "Nome persona": 9,
}


def _dedupe_person_correlations(correlations):
    """Unisci duplicati stesso identificatore e stessi target.

    Lo stesso socio veniva emesso anche come generico "Nome persona"
    (e un amministratore anche come socio): tieni il tipo piu'
    specifico, unisci provenance/sources/contraddizioni senza perdere
    l'origine. Vale anche per gli altri tipi: formato diverso dello
    stesso telefono/email e target in ordine diverso sono una prova
    sola. Target diversi restano correlazioni distinte.
    """

    from .executive import _contradiction_list, _fold, _identifier_key

    merged = {}
    order = []
    for item in correlations:
        targets = tuple(sorted({str(t) for t in item.get("targets") or ()}))
        folded_type = _fold(item.get("type"))
        if item.get("type") in _PERSON_CORRELATION_PRIORITY:
            key = ("person", _person_name(item.get("value") or ""), targets)
        elif "email" in folded_type:
            key = ("email", _identifier_key(item.get("type"), item.get("value")), targets)
        elif "telefono" in folded_type or "phone" in folded_type:
            key = ("telefono", _identifier_key(item.get("type"), item.get("value")), targets)
        elif "wallet" in folded_type:
            key = ("wallet", _identifier_key(item.get("type"), item.get("value")), targets)
        else:
            key = ("other", folded_type, _identifier_key(item.get("type"), item.get("value")), targets)
        if key not in merged:
            merged[key] = dict(item)
            merged[key]["targets"] = list(targets)
            order.append(key)
            continue
        current = merged[key]
        # Provenance unita per target, indipendentemente dal vincitore.
        provenance = {
            target: sorted(set(values))
            for target, values in (current.get("provenance") or {}).items()
        }
        for target, values in (item.get("provenance") or {}).items():
            provenance[target] = sorted(set(provenance.get(target, [])) | set(values))
        sources = sorted(set(current.get("sources") or []) | set(item.get("sources") or []))
        contradictions = sorted(
            set(_contradiction_list(current)) | set(_contradiction_list(item)),
            key=_fold,
        )
        current_priority = _PERSON_CORRELATION_PRIORITY.get(current.get("type"), 9)
        item_priority = _PERSON_CORRELATION_PRIORITY.get(item.get("type"), 9)
        winner = dict(item) if item_priority < current_priority else current
        if str(current.get("strength")) == "strong" or str(item.get("strength")) == "strong":
            winner["strength"] = "strong"
        winner["targets"] = list(targets)
        winner["provenance"] = provenance
        winner["sources"] = sources
        if contradictions:
            winner["contradictions"] = contradictions
        merged[key] = winner
    return [merged[key] for key in order]


def _provisional_review(item):
    """Revisione citata: match provvisorio, mai asserzione di identita'.

    Idea generica (Feed, osint-correlation-framework MIT): un
    identificatore uguale non prova stessa persona/organizzazione.
    Implementazione originale.
    """
    prov=item.get("provenance") or {}
    citations=[{"target":t,"sources":sorted(set(prov.get(t) or []))} for t in item.get("targets") or []]
    # Indipendenza = famiglie di provenienza distinte: alias/mirror della
    # stessa catena (RDAP/WHOIS, sito/homepage) non corroborano due volte,
    # e input utente/report interno non sono evidenza indipendente.
    from .executive import _NON_EVIDENCE_FAMILIES, source_families
    families = source_families(prov) | source_families(item.get("sources"))
    independent=len(families - _NON_EVIDENCE_FAMILIES)
    return {
        "status": "provisional",
        "identity_assertion": False,
        "match_basis": f"{item.get('type')}: {item.get('value')}",
        "citations": citations,
        "independent_source_groups": independent,
        "confirm_with": ["secondo identificatore indipendente", "fonte primaria/registro ufficiale", "contesto coerente (ruolo, periodo, luogo)"],
        "refute_if": ["omonimia", "identificatore condiviso/riusato (telefono ufficio, hosting, agenzia)", "dati anagrafici o societari incompatibili"],
        "note": "correlazione provvisoria da revisione citata: identificatore uguale non prova stessa identita'/organizzazione",
    }

def _attach_review(item):
    review=_provisional_review(item)
    item["review"]=review
    item["review_status"]="provisional"
    item["identity_assertion"]=False
    # Lettura entita'/confidenza deterministica: chiarisce omonimia,
    # infrastruttura condivisa e solidita' senza attribuire identita'.
    from .executive import _entity_status, calibrate_evidence_confidence
    status, note = _entity_status(item)
    item["entity_status"] = status
    item["entity_note"] = note
    item["evidence_confidence"] = calibrate_evidence_confidence(
        {**item, "independent_source_groups": review["independent_source_groups"]}
    )
    return item


def find_correlations(
    reports: Mapping[str, Mapping[str, Any]], min_shared: int = 2
) -> list[dict[str, Any]]:
    """Return JSON-compatible shared identifiers in legacy-compatible order."""

    index, strength, provenance = _build_correlation_index_with_provenance(reports)
    correlations = []
    for fingerprint, targets in index.items():
        if len(targets) < min_shared:
            continue
        item_strength = strength[fingerprint]
        prov = {
            target: sorted(provenance[fingerprint].get(target, {"report di scansione"}))
            for target in sorted(targets)
        }
        correlations.append(
            {
                "type": fingerprint[0],
                "value": fingerprint[1],
                "strength": item_strength,
                "targets": sorted(targets),
                "provenance": prov,
                "sources": sorted({source for values in prov.values() for source in values}),
                "reason": (
                    "identificativo specifico condiviso; provenienza indicata per target"
                    if item_strength == "strong"
                    else "segnale debole condiviso: possibile omonimia, ufficio condiviso o infrastruttura comune; da corroborare"
                ),
            }
        )
    correlations = [_attach_review(i) for i in _dedupe_person_correlations(correlations)]
    # Nomi simili ma non identici (rapidfuzz o difflib, soglia prudente):
    # correlazione DEBOLE da verificare, mai prova: omonimia e varianti
    # di trascrizione sono comuni (es. nome breve vs nome completo).
    from ..optional_libs import similar_name_pairs

    names = _names_by_target(reports)
    all_names = sorted({name for values in names.values() for name in values})
    for pair in similar_name_pairs(all_names, threshold=90.0):
        first, second = pair["names"]
        targets = sorted(
            target
            for target, values in names.items()
            if first in values or second in values
        )
        # Serve che i due nomi stiano in target diversi.
        first_targets = {t for t, v in names.items() if first in v}
        second_targets = {t for t, v in names.items() if second in v}
        if len(targets) >= min_shared and first_targets != second_targets:
            correlations.append(
                {
                    "type": "Nome simile (da verificare)",
                    "value": f"{first} ~ {second} (similarita' {pair['similarity']:.0f}%)",
                    "strength": "weak",
                    "targets": targets,
                    "provenance": {target: ["nomi in report/registro"] for target in targets},
                    "sources": ["nomi in report/registro"],
                    "reason": "nomi simili ma non identici: possibile omonimia o variante, da verificare",
                }
            )
    correlations = [_attach_review(i) if "review" not in i else i for i in correlations]
    correlations.sort(
        key=lambda item: (item["strength"] != "strong", -len(item["targets"]))
    )
    return correlations


__all__ = [
    "build_correlation_index",
    "canonical_phone",
    "correlation_index",
    "extract_fingerprints",
    "extract_fingerprints_with_provenance",
    "find_correlations",
    "is_generic_infra",
    "is_generic_whois_email",
    "normalize_phone",
    "registry_phones",
]
