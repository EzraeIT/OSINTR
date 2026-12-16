"""Registri imprese nazionali gratuiti (FR, NO, FI, CZ, PL, EE; CH dormiente).

Adapter verso le API pubbliche *ufficiali* di cinque registri europei,
verificate dal vivo il 2026-12-14 con una richiesta innocua ciascuna
(entita' note: ORANGE, EQUINOR ASA, Nokia Oyj, Skoda Auto a.s.,
ORLEN SPOLKA AKCYJNA) piu' una richiesta per un identificativo
inesistente. Tutte hanno risposto senza chiave e senza account:

* FR - API Recherche d'entreprises (Annuaire des Entreprises / DINUM,
  dati Sirene INSEE + RNE): ``GET /search?q=...``. Nota verificata dal
  vivo: ``q=siren:<numero>`` restituisce zero risultati, mentre il
  SIREN nudo funziona; qui si interroga il numero nudo e si filtra
  l'uguaglianza esatta lato client, mai fidandosi dell'ordine.
* NO - Enhetsregisteret (Bronnoysundregistrene, open data NLOD):
  ricerca per nome e scheda per organisasjonsnummer.
* FI - PRH Avoindata YTJ v3 (CC BY 4.0, attribuzione a PRH): ricerca
  per nome e per Business ID (Y-tunnus).
* CZ - ARES (Ministero delle Finanze): scheda per ICO e ricerca
  ``POST /ekonomicke-subjekty/vyhledat``.
* PL - KRS (Ministero della Giustizia): *solo* estratto corrente per
  numero KRS (``OdpisAktualny``); l'API non offre ricerca per nome,
  quindi per nome si risponde ``skipped`` con il rimando alla ricerca
  manuale ufficiale, senza inventare risultati.

* EE - e-Business Register (RIK): servizio pubblico di ricerca
  ``GET /eng/api/autocomplete?q=...`` senza chiave, verificato dal
  vivo il 2026-12-15 per nome, codice registro esatto e query vuota.
  E' il servizio di ricerca del portale, non l'API contrattuale:
  nessun SLA documentato, solo dati base e le entita' cancellate
  non vengono restituite; dichiarato nelle limitazioni.

Audit 2026-12-15 di altre fonti gratuite: Lituania (JAR/data.gov.lt)
ha risposto HTTP 500 e Slovacchia (RPO) HTTP 503 alla verifica dal
vivo, quindi NON integrate finche' non rispondono; Danimarca CVR,
Irlanda CRO, Svezia Bolagsverket e Croazia richiedono credenziali/
registrazione gratuita, Estonia API completa richiede contratto:
restano fuori finche' non ci sono credenziali dell'utente.

La Svizzera (CH, ZefixPublicREST) e' dichiarata ma dormiente: dal vivo
ha risposto HTTP 401 senza credenziali. Le credenziali sono gratuite
ma rilasciate su richiesta dall'Ufficio federale di giustizia; senza
credenziali esplicite del chiamante non viene fatta nessuna richiesta.
Il parsing CH e' quindi coperto solo da test mock, non verificato dal
vivo con credenziali reali.

Principi (gli stessi del resto di osintr):

* nessuna attribuzione d'identita': una ricerca per nome restituisce
  candidati omonimi possibili; solo l'identificativo esatto identifica
  la scheda, e anche cosi' il collegamento col target va provato a
  parte. Le avvertenze viaggiano nel risultato (``avvertenze``).
* provenienza sempre dichiarata: editore, URL API, URL del registro,
  regolatore finanziario del paese (verifica manuale degli avvisi),
  data/ora di recupero, autenticazione, licenza e limiti noti.
* errori in italiano e distinti: identificativo malformato (nessuna
  rete), non trovato (``ok`` con zero risultati, non un errore),
  servizio irraggiungibile/limitato (``error``), paese o modalita' non
  supportati (``skipped``). Un guasto non diventa mai "non esiste".
* minimizzazione dei dati personali: dirigenti FR, ruoli NO, organi CZ
  e persone (gia' mascherate) PL non vengono richiesti ne' riportati;
  il payload grezzo non viene conservato nel risultato.
* codici di stato non interpretati senza fonte: dove il registro
  espone solo un codice (es. FI), lo stato normalizzato resta
  ``sconosciuto`` e il codice grezzo resta visibile.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    ok_result,
    parse_json,
    post_bytes,
    response_status,
    service_message,
    skipped_result,
)

#: Data dell'ultima verifica dal vivo degli endpoint senza chiave.
LIVE_VERIFIED_ON = "2026-12-14"
MAX_LIMIT = 25
DEFAULT_LIMIT = 5

_HEADERS = {"User-Agent": "osintr/1.0", "Accept": "application/json"}


@dataclass(frozen=True)
class CountryRegistrySpec:
    """Metadati dichiarati di un registro nazionale (mai dedotti)."""

    country: str
    country_name_it: str
    source_id: str
    registry_name: str
    publisher: str
    api_base_url: str
    registry_url: str
    documentation_url: str
    regulator_name: str
    regulator_url: str
    identifier_label: str
    auth: str  # "nessuna" | "credenziali gratuite su richiesta"
    requires_credentials: bool
    name_search: bool
    rate_limit_note: str
    license_note: str
    limitations: tuple[str, ...]
    live_verified_on: str = ""
    live_note: str = ""

    @property
    def active_without_key(self) -> bool:
        return not self.requires_credentials

    def to_dict(self) -> dict[str, Any]:
        return {
            "paese": self.country,
            "paese_nome": self.country_name_it,
            "fonte_id": self.source_id,
            "registro": self.registry_name,
            "editore": self.publisher,
            "url_api": self.api_base_url,
            "url_registro": self.registry_url,
            "url_documentazione": self.documentation_url,
            "regolatore": self.regulator_name,
            "url_regolatore": self.regulator_url,
            "identificativo": self.identifier_label,
            "autenticazione": self.auth,
            "richiede_credenziali": self.requires_credentials,
            "ricerca_per_nome": self.name_search,
            "limiti_frequenza": self.rate_limit_note,
            "licenza": self.license_note,
            "limitazioni": list(self.limitations),
            "verificato_live_il": self.live_verified_on,
            "nota_verifica_live": self.live_note,
        }


COUNTRY_REGISTRIES: dict[str, CountryRegistrySpec] = {
    "FR": CountryRegistrySpec(
        country="FR",
        country_name_it="Francia",
        source_id="fr_annuaire_entreprises",
        registry_name="Annuaire des Entreprises / API Recherche d'entreprises",
        publisher="DINUM (dati Sirene INSEE e RNE INPI)",
        api_base_url="https://recherche-entreprises.api.gouv.fr",
        registry_url="https://annuaire-entreprises.data.gouv.fr/",
        documentation_url="https://recherche-entreprises.api.gouv.fr/docs/",
        regulator_name="AMF - listes noires",
        regulator_url=(
            "https://www.amf-france.org/fr/espace-epargnants/"
            "proteger-son-epargne/listes-noires-et-mises-en-garde"
        ),
        identifier_label="SIREN (9 cifre; accettati anche SIRET e P.IVA FR)",
        auth="nessuna",
        requires_credentials=False,
        name_search=True,
        rate_limit_note=(
            "limite pubblicato circa 7 richieste/secondo per IP: "
            "oltre, HTTP 429"
        ),
        license_note="Licence Ouverte / Etalab 2.0 (riuso con attribuzione)",
        limitations=(
            "ricerca testuale: i risultati per nome sono candidati, "
            "l'omonimia e' frequente (il totale e' tagliato a 10000)",
            "dirigenti non riportati (dati personali, minimizzazione)",
            "forma giuridica e fascia dipendenti sono codici Sirene",
        ),
        live_verified_on=LIVE_VERIFIED_ON,
        live_note=(
            "HTTP 200 senza chiave per nome e per SIREN nudo; "
            "q=siren:<numero> ha restituito 0 risultati dal vivo, "
            "percio' non viene usato"
        ),
    ),
    "NO": CountryRegistrySpec(
        country="NO",
        country_name_it="Norvegia",
        source_id="no_brreg_enhetsregisteret",
        registry_name="Enhetsregisteret (registro delle entita')",
        publisher="Bronnoysundregistrene",
        api_base_url="https://data.brreg.no/enhetsregisteret/api",
        registry_url="https://www.brreg.no/",
        documentation_url=(
            "https://data.brreg.no/enhetsregisteret/api/"
            "dokumentasjon/en/index.html"
        ),
        regulator_name="Finanstilsynet - advarsler",
        regulator_url="https://www.finanstilsynet.no/",
        identifier_label="organisasjonsnummer (9 cifre)",
        auth="nessuna (endpoint autorisert-api escluso: richiede Maskinporten)",
        requires_credentials=False,
        name_search=True,
        rate_limit_note="nessun limite numerico pubblicato; uso prudente",
        license_note="NLOD (Norwegian Licence for Open Government Data)",
        limitations=(
            "le sotto-unita' (underenheter) sono una collezione separata "
            "e non vengono interrogate qui",
            "ruoli/organi non richiesti (dati personali, minimizzazione)",
        ),
        live_verified_on=LIVE_VERIFIED_ON,
        live_note="HTTP 200 senza chiave per nome e numero; 404 per numero inesistente",
    ),
    "FI": CountryRegistrySpec(
        country="FI",
        country_name_it="Finlandia",
        source_id="fi_prh_ytj",
        registry_name="YTJ / PRH Avoindata (opendata-ytj-api v3)",
        publisher="PRH - Patentti- ja rekisterihallitus",
        api_base_url="https://avoindata.prh.fi/opendata-ytj-api/v3",
        registry_url="https://www.ytj.fi/",
        documentation_url="https://avoindata.prh.fi/en/ytj/swagger-ui",
        regulator_name="FIN-FSA - warnings",
        regulator_url="https://www.finanssivalvonta.fi/",
        identifier_label="Business ID / Y-tunnus (NNNNNNN-N)",
        auth="nessuna",
        requires_credentials=False,
        name_search=True,
        rate_limit_note=(
            "nessun limite numerico pubblicato; HTTP 429 possibile, "
            "per estrazioni massive esiste il file giornaliero"
        ),
        license_note="CC BY 4.0 (attribuzione a PRH obbligatoria)",
        limitations=(
            "niente titolari effettivi, email, telefoni o organi "
            "nell'open data PRH",
            "stato del registro commerciale esposto come codice: "
            "non interpretato senza tabella ufficiale",
            "nomi storici e nomi ausiliari riportati come alternative",
        ),
        live_verified_on=LIVE_VERIFIED_ON,
        live_note="HTTP 200 senza chiave per nome e Business ID; totale 0 per ID inesistente",
    ),
    "CZ": CountryRegistrySpec(
        country="CZ",
        country_name_it="Cechia",
        source_id="cz_ares",
        registry_name="ARES - Administrativni registr ekonomickych subjektu",
        publisher="Ministero delle Finanze della Repubblica Ceca",
        api_base_url="https://ares.gov.cz/ekonomicke-subjekty-v-be/rest",
        registry_url="https://ares.gov.cz/",
        documentation_url="https://ares.gov.cz/stranky/popis",
        regulator_name="CNB - varovani (avvisi)",
        regulator_url="https://www.cnb.cz/",
        identifier_label="ICO (8 cifre)",
        auth="nessuna",
        requires_credentials=False,
        name_search=True,
        rate_limit_note=(
            "limiti d'uso pubblicati dall'editore (restrizioni possibili "
            "oltre circa 500 richieste/minuto o query ripetute)"
        ),
        license_note="dati pubblici ARES con attribuzione della fonte",
        limitations=(
            "ARES aggrega registri sorgente: lo stato per registro e' "
            "riportato grezzo (AKTIVNI/ZANIKLY/NEEXISTUJICI)",
            "estratto del registro pubblico con organi non richiesto "
            "(dati personali, minimizzazione)",
            "forma giuridica esposta come codice numerico",
        ),
        live_verified_on=LIVE_VERIFIED_ON,
        live_note="HTTP 200 senza chiave per ICO e ricerca POST per nome; 404 per ICO inesistente",
    ),
    "PL": CountryRegistrySpec(
        country="PL",
        country_name_it="Polonia",
        source_id="pl_krs",
        registry_name="KRS - Krajowy Rejestr Sadowy (estratto corrente)",
        publisher="Ministero della Giustizia polacco",
        api_base_url="https://api-krs.ms.gov.pl/api/krs",
        registry_url="https://ekrs.ms.gov.pl/",
        documentation_url="",
        regulator_name="KNF - ostrzezenia publiczne",
        regulator_url=(
            "https://www.knf.gov.pl/dla_konsumenta/ostrzezenia_publiczne"
        ),
        identifier_label="numer KRS (10 cifre)",
        auth="nessuna",
        requires_credentials=False,
        name_search=False,
        rate_limit_note="nessun limite numerico pubblicato; risposte lente (secondi)",
        license_note="dati pubblici KRS (estratto corrente gratuito)",
        limitations=(
            "l'API non offre ricerca per nome: serve il numero KRS "
            "(ricerca manuale su ekrs.ms.gov.pl)",
            "ditte individuali non in KRS (registro CEIDG separato)",
            "persone nell'estratto gia' mascherate dall'editore e qui "
            "non riportate; sezioni 4-6 riportate solo come chiavi",
            "registro P (imprenditori) provato prima, poi S "
            "(associazioni/fondazioni) se non trovato e non specificato",
        ),
        live_verified_on=LIVE_VERIFIED_ON,
        live_note="HTTP 200 senza chiave per KRS noto (registro P); 404 per numero inesistente",
    ),
    "EE": CountryRegistrySpec(
        country="EE",
        country_name_it="Estonia",
        source_id="ee_ariregister",
        registry_name="e-Business Register (Ariregister)",
        publisher="RIK - Centre of Registers and Information Systems",
        api_base_url="https://ariregister.rik.ee/eng/api",
        registry_url="https://ariregister.rik.ee/eng",
        documentation_url="https://avaandmed.ariregister.rik.ee/en",
        regulator_name="Finantsinspektsioon - warnings",
        regulator_url="https://www.fi.ee/en",
        identifier_label="codice registro (registrikood, 8 cifre)",
        auth="nessuna (servizio pubblico di ricerca del portale)",
        requires_credentials=False,
        name_search=True,
        rate_limit_note=(
            "nessun limite pubblicato per il servizio di ricerca; "
            "uso prudente, possibili limiti anti-abuso"
        ),
        license_note="dati pubblici del registro; open data RIK CC BY 4.0",
        limitations=(
            "servizio di ricerca pubblico del portale, non l'API "
            "contrattuale RIK: nessun SLA documentato",
            "solo dati base: niente organi, soci, attivita' o bilanci",
            "le entita' cancellate dal registro non vengono restituite: "
            "zero risultati non prova che non siano mai esistite",
            "forma giuridica e stato sono codici del registro; solo "
            "R (registrata) viene normalizzato, gli altri restano grezzi",
        ),
        live_verified_on="2026-12-15",
        live_note=(
            "HTTP 200 senza chiave per nome e codice esatto; "
            "lista vuota per codice/nome inesistente"
        ),
    ),
    "CH": CountryRegistrySpec(
        country="CH",
        country_name_it="Svizzera",
        source_id="ch_zefix",
        registry_name="Zefix - indice centrale dei registri di commercio cantonali",
        publisher="Ufficio federale di giustizia (UFRC)",
        api_base_url="https://www.zefix.admin.ch/ZefixPublicREST/api/v1",
        registry_url="https://www.zefix.ch/",
        documentation_url="https://www.zefix.admin.ch/ZefixPublicREST/",
        regulator_name="FINMA - warning list",
        regulator_url="https://www.finma.ch/en/finma-public/warning-list/",
        identifier_label="UID (CHE-XXX.XXX.XXX)",
        auth=(
            "credenziali gratuite su richiesta (HTTP Basic, rilasciate "
            "dall'Ufficio federale di giustizia): senza, HTTP 401"
        ),
        requires_credentials=True,
        name_search=True,
        rate_limit_note="secondo le condizioni delle credenziali rilasciate",
        license_note="secondo le condizioni ZefixPublicREST",
        limitations=(
            "dormiente senza credenziali esplicite del chiamante: "
            "nessuna richiesta viene fatta",
            "parsing coperto solo da test mock: non verificato dal "
            "vivo con credenziali reali",
        ),
        live_verified_on=LIVE_VERIFIED_ON,
        live_note="HTTP 401 senza credenziali (verificato dal vivo); nessun dato ottenuto",
    ),
}


def supported_countries() -> tuple[str, ...]:
    """Codici paese gestiti, in ordine stabile."""
    return tuple(COUNTRY_REGISTRIES)


def list_country_registries() -> list[dict[str, Any]]:
    """Catalogo dichiarativo per CLI/report (nessuna rete)."""
    return [spec.to_dict() for spec in COUNTRY_REGISTRIES.values()]


def country_registry_spec(country: str | None) -> CountryRegistrySpec | None:
    code = (country or "").strip().upper()
    code = {"UK": "GB"}.get(code, code)
    return COUNTRY_REGISTRIES.get(code)


# ---------------------------------------------------------------------------
# Identificativi: normalizzazione e cifra di controllo (formato, non esistenza)
# ---------------------------------------------------------------------------


class IdentifierError(ValueError):
    """Identificativo malformato; messaggio in italiano."""


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value or "")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _mod11_check(digits: str, weights: Sequence[int]) -> int | None:
    """Cifra di controllo mod-11; None se la combinazione non e' assegnabile."""
    rest = sum(int(d) * w for d, w in zip(digits, weights)) % 11
    if rest == 0:
        return 0
    if rest == 1:
        return None
    return 11 - rest


def normalize_identifier(country: str, value: str) -> str:
    """Normalizza e valida formato/cifra di controllo dell'identificativo.

    Solleva :class:`IdentifierError` (italiano) senza toccare la rete.
    La validita' formale non prova che l'entita' esista nel registro.
    """
    spec = country_registry_spec(country)
    if spec is None:
        raise IdentifierError(f"paese non supportato: {country!r}")
    raw = (value or "").strip().upper()
    if not raw:
        raise IdentifierError(
            f"identificativo {spec.identifier_label} obbligatorio"
        )
    code = spec.country
    if code == "FR":
        digits = _digits(raw)
        if raw.startswith("FR") and len(digits) == 11:
            digits = digits[2:]  # P.IVA FR: chiave 2 cifre + SIREN
        elif len(digits) == 14:
            digits = digits[:9]  # SIRET: SIREN + NIC
        if len(digits) != 9:
            raise IdentifierError(
                "SIREN non valido: attese 9 cifre (oppure SIRET di 14 "
                "o P.IVA FR)"
            )
        if not digits.startswith("356000000") and not _luhn_ok(digits):
            raise IdentifierError(
                f"SIREN {digits}: cifra di controllo (Luhn) non valida"
            )
        return digits
    if code == "NO":
        digits = _digits(raw)
        if len(digits) != 9:
            raise IdentifierError(
                "organisasjonsnummer non valido: attese 9 cifre"
            )
        check = _mod11_check(digits[:8], (3, 2, 7, 6, 5, 4, 3, 2))
        if check is None or check != int(digits[8]):
            raise IdentifierError(
                f"organisasjonsnummer {digits}: cifra di controllo "
                "mod-11 non valida"
            )
        return digits
    if code == "FI":
        compact = raw.removeprefix("FI").replace(" ", "")
        digits = _digits(compact)
        if len(digits) != 8:
            raise IdentifierError(
                "Business ID (Y-tunnus) non valido: atteso formato "
                "NNNNNNN-N (7 cifre, trattino, cifra di controllo)"
            )
        check = _mod11_check(digits[:7], (7, 9, 10, 5, 8, 4, 2))
        if check is None or check != int(digits[7]):
            raise IdentifierError(
                f"Business ID {digits[:7]}-{digits[7]}: cifra di "
                "controllo mod-11 non valida"
            )
        return f"{digits[:7]}-{digits[7]}"
    if code == "CZ":
        digits = _digits(raw.removeprefix("CZ"))
        if not digits or len(digits) > 8:
            raise IdentifierError("ICO non valido: attese al massimo 8 cifre")
        digits = digits.zfill(8)
        weighted = sum(
            int(d) * w for d, w in zip(digits[:7], (8, 7, 6, 5, 4, 3, 2))
        )
        if (11 - (weighted % 11)) % 10 != int(digits[7]):
            raise IdentifierError(
                f"ICO {digits}: cifra di controllo non valida"
            )
        return digits
    if code == "PL":
        digits = _digits(raw)
        if not digits or len(digits) > 10:
            raise IdentifierError(
                "numer KRS non valido: attese al massimo 10 cifre"
            )
        return digits.zfill(10)
    if code == "EE":
        digits = _digits(raw.removeprefix("EE"))
        if len(digits) != 8:
            raise IdentifierError(
                "codice registro EE non valido: attese 8 cifre"
            )
        return digits
    if code == "CH":
        digits = _digits(raw)
        if not raw.startswith("CHE") or len(digits) != 9:
            raise IdentifierError(
                "UID svizzero non valido: atteso formato CHE-XXX.XXX.XXX"
            )
        check = _mod11_check(digits[:8], (5, 4, 3, 2, 7, 6, 5, 4))
        if check is None or check != int(digits[8]):
            raise IdentifierError(
                f"UID CHE{digits}: cifra di controllo mod-11 non valida"
            )
        return f"CHE{digits}"
    raise IdentifierError(f"paese non supportato: {country!r}")  # pragma: no cover


def looks_like_identifier(country: str, value: str) -> bool:
    """True se il valore e' un identificativo formalmente valido del paese."""
    try:
        normalize_identifier(country, value)
    except IdentifierError:
        return False
    # Un nome puramente numerico corto non deve diventare un KRS/ICO
    # riempito di zeri: per PL/CZ serve la lunghezza piena o il prefisso.
    code = (country or "").strip().upper()
    digits = _digits(value or "")
    if code == "PL" and len(digits) < 10:
        return False
    if code == "CZ" and len(digits) < 8:
        return False
    return True


# ---------------------------------------------------------------------------
# Normalizzazione delle schede
# ---------------------------------------------------------------------------


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _join(parts: Sequence[Any], sep: str = ", ") -> str:
    return sep.join(p for p in (_text(part) for part in parts) if p)


def _entity(
    spec: CountryRegistrySpec,
    *,
    name: str,
    identifier_type: str,
    identifier_value: str,
    alternative_names: Sequence[str] = (),
    other_identifiers: Mapping[str, Any] | None = None,
    legal_form: str = "",
    status_raw: str = "",
    status_normalized: str = "sconosciuto",
    status_note: str = "",
    address_text: str = "",
    address_parts: Mapping[str, Any] | None = None,
    registered_on: str = "",
    registry_updated_on: str = "",
    activities: Sequence[Mapping[str, Any]] = (),
    website: str = "",
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "paese": spec.country,
        "fonte_id": spec.source_id,
        "nome": name,
        "nomi_alternativi": [
            n for n in dict.fromkeys(alternative_names) if n and n != name
        ],
        "identificativo": {"tipo": identifier_type, "valore": identifier_value},
        "altri_identificativi": dict(other_identifiers or {}),
        "forma_giuridica": legal_form,
        "stato_registro": status_raw,
        "stato_normalizzato": status_normalized,
        "stato_nota": status_note,
        "indirizzo": {
            "testo": address_text,
            **dict(address_parts or {}),
        },
        "data_registrazione": registered_on,
        "data_aggiornamento_registro": registry_updated_on,
        "attivita": [dict(item) for item in activities],
        "sito_web": website,
        "extra": dict(extra or {}),
    }


def _parse_fr(spec: CountryRegistrySpec, item: Mapping[str, Any]) -> dict[str, Any]:
    siege = item.get("siege") if isinstance(item.get("siege"), Mapping) else {}
    state = _text(item.get("etat_administratif"))
    normalized = {"A": "attivo", "C": "cessato"}.get(state, "sconosciuto")
    tva = item.get("tva")
    other: dict[str, Any] = {}
    if isinstance(tva, list) and tva:
        other["piva_fr"] = _text(tva[0])
    if _text(siege.get("siret")):
        other["siret_sede"] = _text(siege.get("siret"))
    return _entity(
        spec,
        name=_text(item.get("nom_complet") or item.get("nom_raison_sociale")),
        alternative_names=[
            _text(item.get("nom_raison_sociale")),
            _text(item.get("sigle")),
        ],
        identifier_type="SIREN",
        identifier_value=_text(item.get("siren")),
        other_identifiers=other,
        legal_form=_text(item.get("nature_juridique")),
        status_raw=state,
        status_normalized=normalized,
        status_note="etat_administratif Sirene: A=attiva, C=cessata",
        address_text=_text(siege.get("adresse")),
        address_parts={
            "cap": _text(siege.get("code_postal")),
            "citta": _text(siege.get("libelle_commune")),
            "paese": "FR",
        },
        registered_on=_text(item.get("date_creation")),
        registry_updated_on=_text(item.get("date_mise_a_jour")),
        activities=[
            {
                "codice": _text(item.get("activite_principale")),
                "descrizione": "",
                "sistema": "NAF",
            }
        ]
        if _text(item.get("activite_principale"))
        else [],
        extra={
            "categoria_impresa": _text(item.get("categorie_entreprise")),
            "fascia_dipendenti_codice": _text(
                item.get("tranche_effectif_salarie")
            ),
            "stabilimenti": item.get("nombre_etablissements"),
            "stabilimenti_aperti": item.get("nombre_etablissements_ouverts"),
            "data_chiusura": _text(item.get("date_fermeture")),
            "statut_diffusion": _text(item.get("statut_diffusion")),
        },
    )


def _parse_no(spec: CountryRegistrySpec, item: Mapping[str, Any]) -> dict[str, Any]:
    address = (
        item.get("forretningsadresse")
        if isinstance(item.get("forretningsadresse"), Mapping)
        else {}
    )
    street = ", ".join(
        _text(part) for part in (address.get("adresse") or []) if _text(part)
    )
    flags = {
        "konkurs_fallimento": bool(item.get("konkurs")),
        "underAvvikling_liquidazione": bool(item.get("underAvvikling")),
        "underTvangsavvikling_liquidazione_coatta": bool(
            item.get("underTvangsavviklingEllerTvangsopplosning")
        ),
    }
    if flags["konkurs_fallimento"]:
        normalized, note = "fallimento", "konkurs=true nel registro"
    elif any(flags.values()):
        normalized, note = "in_liquidazione", "flag di liquidazione attivo"
    else:
        normalized, note = (
            "attivo",
            "nessun flag di fallimento/liquidazione attivo nella scheda",
        )
    form = item.get("organisasjonsform") or {}
    activities = []
    for key in ("naeringskode1", "naeringskode2", "naeringskode3"):
        code = item.get(key)
        if isinstance(code, Mapping) and _text(code.get("kode")):
            activities.append(
                {
                    "codice": _text(code.get("kode")),
                    "descrizione": _text(code.get("beskrivelse")),
                    "sistema": "NACE (naeringskode)",
                }
            )
    historical = [
        _text(entry.get("navn"))
        for entry in (item.get("historiskeNavn") or [])
        if isinstance(entry, Mapping)
    ]
    return _entity(
        spec,
        name=_text(item.get("navn")),
        alternative_names=historical,
        identifier_type="organisasjonsnummer",
        identifier_value=_text(item.get("organisasjonsnummer")),
        legal_form=_join(
            [form.get("kode"), form.get("beskrivelse")], sep=" - "
        )
        if isinstance(form, Mapping)
        else "",
        status_raw=json.dumps(flags, ensure_ascii=False),
        status_normalized=normalized,
        status_note=note,
        address_text=_join(
            [
                street,
                _join([address.get("postnummer"), address.get("poststed")], " "),
                address.get("land"),
            ]
        ),
        address_parts={
            "via": street,
            "cap": _text(address.get("postnummer")),
            "citta": _text(address.get("poststed") or address.get("kommune")),
            "paese": _text(address.get("landkode") or "NO"),
        },
        registered_on=_text(item.get("registreringsdatoEnhetsregisteret")),
        activities=activities,
        website=_text(item.get("hjemmeside")),
        extra={
            "data_costituzione": _text(item.get("stiftelsesdato")),
            "dipendenti_registrati": item.get("antallAnsatte"),
            "registrata_foretaksregisteret": item.get(
                "registrertIForetaksregisteret"
            ),
            "registrata_mva_iva": item.get("registrertIMvaregisteret"),
            "ultimo_bilancio_depositato": _text(
                item.get("sisteInnsendteAarsregnskap")
            ),
        },
    )


def _description_en(descriptions: Any) -> str:
    """Descrizione inglese (languageCode 3) se presente, altrimenti la prima."""
    if not isinstance(descriptions, list):
        return ""
    fallback = ""
    for entry in descriptions:
        if not isinstance(entry, Mapping):
            continue
        text = _text(entry.get("description"))
        if _text(entry.get("languageCode")) == "3" and text:
            return text
        fallback = fallback or text
    return fallback


def _parse_fi(spec: CountryRegistrySpec, item: Mapping[str, Any]) -> dict[str, Any]:
    business_id = item.get("businessId") or {}
    names = [n for n in (item.get("names") or []) if isinstance(n, Mapping)]
    current = [
        _text(n.get("name"))
        for n in names
        if _text(n.get("type")) == "1" and not _text(n.get("endDate"))
    ]
    name = current[0] if current else (_text(names[0].get("name")) if names else "")
    forms = [f for f in (item.get("companyForms") or []) if isinstance(f, Mapping)]
    current_forms = [f for f in forms if not _text(f.get("endDate"))] or forms
    legal_form = ""
    if current_forms:
        legal_form = _join(
            [
                current_forms[0].get("type"),
                _description_en(current_forms[0].get("descriptions")),
            ],
            sep=" - ",
        )
    addresses = [
        a for a in (item.get("addresses") or []) if isinstance(a, Mapping)
    ]
    chosen = next((a for a in addresses if a.get("type") == 1), None) or (
        addresses[0] if addresses else {}
    )
    city = ""
    offices = chosen.get("postOffices") or []
    if isinstance(offices, list) and offices:
        finnish = next(
            (
                o
                for o in offices
                if isinstance(o, Mapping) and _text(o.get("languageCode")) == "1"
            ),
            offices[0],
        )
        if isinstance(finnish, Mapping):
            city = _text(finnish.get("city"))
    street = _join(
        [chosen.get("street"), chosen.get("buildingNumber")], sep=" "
    )
    situations = [
        {
            "tipo": _text(s.get("type")),
            "descrizione": _description_en(s.get("descriptions")),
            "data_registrazione": _text(s.get("registrationDate")),
        }
        for s in (item.get("companySituations") or [])
        if isinstance(s, Mapping)
    ]
    line = item.get("mainBusinessLine") or {}
    activities = []
    if isinstance(line, Mapping) and _text(line.get("type")):
        activities.append(
            {
                "codice": _text(line.get("type")),
                "descrizione": _description_en(line.get("descriptions")),
                "sistema": _text(line.get("typeCodeSet") or "TOL"),
            }
        )
    website = item.get("website") or {}
    eu_id = item.get("euId") or {}
    return _entity(
        spec,
        name=name,
        alternative_names=[_text(n.get("name")) for n in names],
        identifier_type="Business ID (Y-tunnus)",
        identifier_value=_text(
            business_id.get("value") if isinstance(business_id, Mapping) else ""
        ),
        other_identifiers=(
            {"eu_id": _text(eu_id.get("value"))}
            if isinstance(eu_id, Mapping) and _text(eu_id.get("value"))
            else {}
        ),
        legal_form=legal_form,
        status_raw=_join(
            [
                f"tradeRegisterStatus={_text(item.get('tradeRegisterStatus'))}",
                f"status={_text(item.get('status'))}",
            ],
            sep="; ",
        ),
        status_normalized="sconosciuto",
        status_note=(
            "codici PRH non interpretati senza tabella ufficiale; "
            "le situazioni registrate (liquidazione/fallimento) sono "
            "in extra.situazioni_registrate"
        ),
        address_text=_join(
            [street, _join([chosen.get("postCode"), city], " "), "Finlandia"]
        ),
        address_parts={
            "via": street,
            "cap": _text(chosen.get("postCode")),
            "citta": city,
            "paese": "FI",
        },
        registered_on=_text(item.get("registrationDate")),
        registry_updated_on=_text(item.get("lastModified")),
        activities=activities,
        website=_text(website.get("url")) if isinstance(website, Mapping) else "",
        extra={"situazioni_registrate": situations},
    )


def _parse_cz(spec: CountryRegistrySpec, item: Mapping[str, Any]) -> dict[str, Any]:
    seat = item.get("sidlo") if isinstance(item.get("sidlo"), Mapping) else {}
    registrations = (
        item.get("seznamRegistraci")
        if isinstance(item.get("seznamRegistraci"), Mapping)
        else {}
    )
    active = [k for k, v in registrations.items() if _text(v) == "AKTIVNI"]
    ceased = [k for k, v in registrations.items() if _text(v) == "ZANIKLY"]
    if _text(item.get("datumZaniku")):
        normalized, note = "cessato", "datumZaniku presente in ARES"
    elif active:
        normalized, note = (
            "attivo",
            "almeno un registro sorgente ARES in stato AKTIVNI",
        )
    elif ceased:
        normalized, note = "cessato", "registri sorgente ARES in stato ZANIKLY"
    else:
        normalized, note = "sconosciuto", "nessuno stato sorgente interpretabile"
    nace = item.get("czNace") or item.get("czNace2008") or []
    return _entity(
        spec,
        name=_text(item.get("obchodniJmeno")),
        identifier_type="ICO",
        identifier_value=_text(item.get("ico")),
        other_identifiers=(
            {"dic_piva": _text(item.get("dic"))} if _text(item.get("dic")) else {}
        ),
        legal_form=_text(item.get("pravniForma")),
        status_raw=json.dumps(
            {k: _text(v) for k, v in registrations.items()},
            ensure_ascii=False,
        ),
        status_normalized=normalized,
        status_note=note,
        address_text=_text(seat.get("textovaAdresa")),
        address_parts={
            "cap": _text(seat.get("psc")),
            "citta": _text(seat.get("nazevObce")),
            "paese": _text(seat.get("kodStatu") or "CZ"),
        },
        registered_on=_text(item.get("datumVzniku")),
        registry_updated_on=_text(item.get("datumAktualizace")),
        activities=[
            {"codice": _text(code), "descrizione": "", "sistema": "CZ-NACE"}
            for code in (nace[:10] if isinstance(nace, list) else [])
            if _text(code)
        ],
        extra={
            "data_cessazione": _text(item.get("datumZaniku")),
            "fonte_primaria": _text(item.get("primarniZdroj")),
            "registri_attivi": active,
            "registri_cessati": ceased,
        },
    )


def _parse_pl(spec: CountryRegistrySpec, payload: Mapping[str, Any]) -> dict[str, Any]:
    extract = payload.get("odpis") or {}
    header = extract.get("naglowekA") or {}
    data = extract.get("dane") or {}
    dzial1 = data.get("dzial1") or {}
    subject = dzial1.get("danePodmiotu") or {}
    identifiers = subject.get("identyfikatory") or {}
    seat_address = dzial1.get("siedzibaIAdres") or {}
    seat = seat_address.get("siedziba") or {}
    address = seat_address.get("adres") or {}
    dzial3 = data.get("dzial3") or {}
    activity = dzial3.get("przedmiotDzialalnosci") or {}
    activities = []
    for entry in activity.get("przedmiotPrzewazajacejDzialalnosci") or []:
        if isinstance(entry, Mapping):
            code = ".".join(
                _text(entry.get(k))
                for k in ("kodDzial", "kodKlasa", "kodPodklasa")
                if _text(entry.get(k))
            )
            activities.append(
                {
                    "codice": code,
                    "descrizione": _text(entry.get("opis")),
                    "sistema": "PKD (attivita' prevalente)",
                }
            )
    dzial6 = data.get("dzial6") or {}
    section6_keys = sorted(dzial6) if isinstance(dzial6, Mapping) else []
    lowered = " ".join(section6_keys).lower()
    if any(word in lowered for word in ("likwid", "upadlosc", "restrukturyz")):
        normalized = "in_liquidazione_o_procedura"
        note = "sezione 6 KRS con voci di liquidazione/fallimento/ristrutturazione"
    else:
        normalized = "sconosciuto"
        note = (
            "estratto corrente presente; assenza di voci in sezione 6 "
            "non interpretata come prova di attivita' regolare"
        )
    other = {
        key: _text(identifiers.get(key))
        for key in ("nip", "regon")
        if _text(identifiers.get(key))
    }
    return _entity(
        spec,
        name=_text(subject.get("nazwa")),
        identifier_type="numer KRS",
        identifier_value=_text(header.get("numerKRS")),
        other_identifiers=other,
        legal_form=_text(subject.get("formaPrawna")),
        status_raw=_join(
            [
                f"rejestr={_text(header.get('rejestr'))}",
                f"stanPozycji={_text(header.get('stanPozycji'))}",
                f"dzial6={','.join(section6_keys)}",
            ],
            sep="; ",
        ),
        status_normalized=normalized,
        status_note=note,
        address_text=_join(
            [
                _join([address.get("ulica"), address.get("nrDomu")], " "),
                _join([address.get("kodPocztowy"), address.get("miejscowosc")], " "),
                address.get("kraj") or seat.get("kraj"),
            ]
        ),
        address_parts={
            "via": _join([address.get("ulica"), address.get("nrDomu")], " "),
            "cap": _text(address.get("kodPocztowy")),
            "citta": _text(address.get("miejscowosc") or seat.get("miejscowosc")),
            "paese": _text(address.get("kraj") or seat.get("kraj")),
        },
        registered_on=_text(header.get("dataRejestracjiWKRS")),
        registry_updated_on=_text(header.get("stanZDnia")),
        activities=activities,
        website=_text(seat_address.get("adresStronyInternetowej")),
        extra={
            "registro": _text(header.get("rejestr")),
            "data_estratto": _text(header.get("dataCzasOdpisu")),
            "ultimo_inserimento_numero": header.get("numerOstatniegoWpisu"),
            "ultimo_inserimento_data": _text(header.get("dataOstatniegoWpisu")),
            "status_opp": subject.get("czyPosiadaStatusOPP"),
            "sezioni_presenti": sorted(data) if isinstance(data, Mapping) else [],
            "sezione6_chiavi": section6_keys,
        },
    )


def _parse_ch(spec: CountryRegistrySpec, item: Mapping[str, Any]) -> dict[str, Any]:
    """Parsing Zefix da schema dichiarato; NON verificato live con credenziali."""
    address = item.get("address") if isinstance(item.get("address"), Mapping) else {}
    legal_form = item.get("legalForm") or {}
    if isinstance(legal_form, Mapping):
        legal_form_text = _join(
            [legal_form.get("id"), legal_form.get("name")], sep=" - "
        )
    else:
        legal_form_text = _text(legal_form)
    status = _text(item.get("status"))
    normalized = {
        "ACTIVE": "attivo",
        "CANCELLED": "cessato",
        "BEING_CANCELLED": "in_liquidazione",
    }.get(status.upper(), "sconosciuto")
    uid = item.get("uid") or {}
    uid_value = (
        _text(uid.get("uidFormatted") or uid.get("uid"))
        if isinstance(uid, Mapping)
        else _text(uid)
    )
    return _entity(
        spec,
        name=_text(item.get("name")),
        identifier_type="UID",
        identifier_value=uid_value,
        other_identifiers=(
            {"ehraid": _text(item.get("ehraid"))}
            if _text(item.get("ehraid"))
            else {}
        ),
        legal_form=legal_form_text,
        status_raw=status,
        status_normalized=normalized,
        status_note="stato Zefix dichiarato; parsing non verificato live",
        address_text=_join(
            [
                _join([address.get("street"), address.get("houseNumber")], " "),
                _join([address.get("swissZipCode"), address.get("city")], " "),
            ]
        ),
        address_parts={
            "cap": _text(address.get("swissZipCode")),
            "citta": _text(address.get("city")),
            "paese": "CH",
        },
        extra={
            "cantone": _text(item.get("canton")),
            "sede": _text(item.get("legalSeat")),
            "scopo": _text(item.get("purpose"))[:500],
        },
    )


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def _parse_ee(spec: CountryRegistrySpec, item: Mapping[str, Any]) -> dict[str, Any]:
    status = _text(item.get("status"))
    reg_code = _text(item.get("reg_code"))
    if reg_code.isdigit():
        reg_code = reg_code.zfill(8)
    historical = item.get("historical_names")
    alternatives = (
        [_text(name) for name in historical if _text(name)]
        if isinstance(historical, list) else []
    )
    return _entity(
        spec,
        name=_text(item.get("name")),
        alternative_names=alternatives,
        identifier_type="codice_registro_ee",
        identifier_value=reg_code,
        legal_form=_text(item.get("legal_form")),
        status_raw=status,
        status_normalized="attivo" if status == "R" else "sconosciuto",
        status_note=(
            "R = entita' registrata nel servizio di ricerca RIK"
            if status == "R" else
            "codice stato non interpretato senza tabella ufficiale"
        ),
        address_text=_join(
            [item.get("legal_address"), item.get("zip_code")]
        ),
        address_parts={
            "via": _text(item.get("legal_address")),
            "cap": _text(item.get("zip_code")),
            "paese": "EE",
        },
        extra={
            "url_scheda": _text(item.get("url")),
            "company_id": item.get("company_id"),
        },
    )


@dataclass
class CountryRegistriesConfig:
    """Impostazioni; le credenziali CH sono solo quelle del chiamante."""

    limit: int = DEFAULT_LIMIT
    user_agent: str = "osintr/1.0"
    zefix_credentials: tuple[str, str] | None = None
    now: Callable[[], datetime] = field(
        default_factory=lambda: (lambda: datetime.now(timezone.utc))
    )


class CountryRegistriesSource:
    """Client registri nazionali dietro il port HTTP iniettato."""

    def __init__(
        self,
        http: HttpClient,
        config: CountryRegistriesConfig | None = None,
    ) -> None:
        self.http = http
        self.config = config or CountryRegistriesConfig()

    # -- utilita' ------------------------------------------------------
    def _headers(self, spec: CountryRegistrySpec) -> dict[str, str]:
        headers = {**_HEADERS, "User-Agent": self.config.user_agent}
        if spec.country == "CH" and self.config.zefix_credentials:
            user, password = self.config.zefix_credentials
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        return headers

    def _limit(self, limit: int | None) -> int:
        value = self.config.limit if limit is None else limit
        return max(1, min(int(value), MAX_LIMIT))

    def _provenance(
        self, spec: CountryRegistrySpec, request_url: str
    ) -> dict[str, Any]:
        return {
            "fonte": spec.registry_name,
            "editore": spec.publisher,
            "url_api": spec.api_base_url,
            "url_richiesta": request_url,
            "url_registro": spec.registry_url,
            "url_documentazione": spec.documentation_url,
            "regolatore_verifica_manuale": spec.regulator_name,
            "url_regolatore": spec.regulator_url,
            "autenticazione": spec.auth,
            "licenza": spec.license_note,
            "limiti_frequenza": spec.rate_limit_note,
            "limitazioni": list(spec.limitations),
            "recuperato_il": self.config.now().astimezone(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "verificato_live_il": spec.live_verified_on,
        }

    def _envelope(
        self,
        spec: CountryRegistrySpec,
        *,
        query_type: str,
        query_value: str,
        entities: list[dict[str, Any]],
        total: int | None,
        request_url: str,
        warnings: Sequence[str] = (),
    ) -> SourceResult[dict[str, Any]]:
        base_warnings = [
            "scheda di registro pubblico: prova l'esistenza registrale, "
            "non attribuisce l'identita' al target ne' prova la "
            "legittimita' dell'attivita'",
            "verificare anche gli avvisi del regolatore finanziario "
            f"del paese ({spec.regulator_name}: {spec.regulator_url})",
        ]
        if query_type == "nome":
            base_warnings.insert(
                0,
                "ricerca per nome: candidati con omonimia possibile; "
                "confrontare identificativo, indirizzo e forma "
                "giuridica prima di qualsiasi collegamento",
            )
        if not entities:
            base_warnings.append(
                "nessun risultato in questo registro per la query: "
                "assenza dal registro interrogato, non prova che "
                "l'entita' non esista altrove"
            )
        data: dict[str, Any] = {
            "paese": spec.country,
            "paese_nome": spec.country_name_it,
            "query": {"tipo": query_type, "valore": query_value},
            "trovati": len(entities),
            "totale_registro": total,
            "troncato": bool(total is not None and total > len(entities)),
            "risultati": entities,
            "provenienza": self._provenance(spec, request_url),
            "avvertenze": [*base_warnings, *warnings],
            "_source": f"{spec.registry_name} ({spec.publisher})",
            "_note": "; ".join(spec.limitations),
        }
        return ok_result(
            spec.source_id,
            data,
            metadata={
                "paese": spec.country,
                "trovati": len(entities),
                "totale_registro": total,
            },
        )

    def _failure(
        self, spec: CountryRegistrySpec, response: Any, request_url: str
    ) -> SourceResult[dict[str, Any]]:
        status = response_status(response)
        detail = service_message(response) if status else ""
        if status == 429:
            message = (
                f"{spec.registry_name}: limite di frequenza raggiunto "
                "(HTTP 429); riprovare piu' tardi, nessun dato ottenuto"
            )
        elif status in (401, 403):
            message = (
                f"{spec.registry_name}: accesso rifiutato (HTTP {status}); "
                f"autenticazione dichiarata: {spec.auth}"
            )
        elif status == 400:
            message = (
                f"{spec.registry_name}: richiesta rifiutata dal registro "
                "(HTTP 400); controllare query e identificativo"
            )
        elif status >= 500:
            message = (
                f"{spec.registry_name}: servizio temporaneamente non "
                f"disponibile (HTTP {status}); assenza non provata"
            )
        elif status == 0:
            message = (
                f"{spec.registry_name}: servizio non raggiungibile "
                "(rete/DNS/proxy); assenza non provata, riprovare con "
                "rete diversa"
            )
        else:
            message = (
                f"{spec.registry_name}: risposta inattesa HTTP {status}; "
                "nessun dato ottenuto"
            )
        metadata: dict[str, Any] = {
            "paese": spec.country,
            "http_status": status,
            "url_richiesta": request_url,
        }
        if detail:
            metadata["dettaglio_tecnico"] = detail
        return error_result(spec.source_id, message, metadata=metadata)

    def _get_json(
        self, spec: CountryRegistrySpec, url: str
    ) -> tuple[Any, SourceResult[dict[str, Any]] | None]:
        response = get_response(self.http, url, headers=self._headers(spec))
        status = response_status(response)
        if status == 404:
            return None, None  # gestito dal chiamante come "non trovato"
        if not 200 <= status < 300:
            return None, self._failure(spec, response, url)
        try:
            return parse_json(response), None
        except (TypeError, ValueError):
            return None, error_result(
                spec.source_id,
                f"{spec.registry_name}: risposta non JSON valida; "
                "formato inatteso, verifica manuale sul registro",
                metadata={"paese": spec.country, "url_richiesta": url},
            )

    # -- API pubblica ---------------------------------------------------
    def search(
        self,
        country: str,
        query: str | None = None,
        *,
        identifier: str | None = None,
        limit: int | None = None,
        register: str | None = None,
    ) -> SourceResult[dict[str, Any]]:
        """Cerca per identificativo esplicito, o per query (auto-rilevata).

        ``register`` vale solo per PL: ``"P"`` o ``"S"``; se omesso si
        prova P e poi S. Per CH servono ``zefix_credentials`` in config.
        """
        spec = country_registry_spec(country)
        if spec is None:
            return skipped_result(
                "country_registries",
                f"paese {country!r} senza registro gratuito integrato "
                f"(supportati: {', '.join(supported_countries())}); "
                "verifica manuale sul registro nazionale",
                metadata={"paese": (country or "").strip().upper()},
            )
        if identifier:
            return self.lookup(spec.country, identifier, register=register)
        value = (query or "").strip()
        if not value:
            return error_result(
                spec.source_id,
                f"query obbligatoria per il registro {spec.country} "
                f"(nome oppure {spec.identifier_label})",
                metadata={"paese": spec.country},
            )
        if looks_like_identifier(spec.country, value):
            return self.lookup(spec.country, value, register=register)
        return self.search_name(spec.country, value, limit=limit)

    def lookup(
        self,
        country: str,
        identifier: str,
        *,
        register: str | None = None,
    ) -> SourceResult[dict[str, Any]]:
        """Scheda per identificativo esatto (validato prima della rete)."""
        spec = country_registry_spec(country)
        if spec is None:
            return skipped_result(
                "country_registries",
                f"paese {country!r} senza registro gratuito integrato "
                f"(supportati: {', '.join(supported_countries())})",
            )
        try:
            normalized = normalize_identifier(spec.country, identifier)
        except IdentifierError as exc:
            return error_result(
                spec.source_id, str(exc), metadata={"paese": spec.country}
            )
        handler = {
            "FR": self._lookup_fr,
            "NO": self._lookup_no,
            "FI": self._lookup_fi,
            "CZ": self._lookup_cz,
            "PL": self._lookup_pl,
            "EE": self._lookup_ee,
            "CH": self._lookup_ch,
        }[spec.country]
        if spec.country == "PL":
            return handler(spec, normalized, register)  # type: ignore[operator]
        return handler(spec, normalized)  # type: ignore[operator]

    def search_name(
        self, country: str, name: str, *, limit: int | None = None
    ) -> SourceResult[dict[str, Any]]:
        """Ricerca per nome (candidati, omonimia possibile)."""
        spec = country_registry_spec(country)
        if spec is None:
            return skipped_result(
                "country_registries",
                f"paese {country!r} senza registro gratuito integrato "
                f"(supportati: {', '.join(supported_countries())})",
            )
        value = " ".join((name or "").split())
        if len(value) < 2:
            return error_result(
                spec.source_id,
                "nome di ricerca troppo corto (almeno 2 caratteri)",
                metadata={"paese": spec.country},
            )
        if not spec.name_search:
            return skipped_result(
                spec.source_id,
                f"{spec.registry_name}: l'API ufficiale non offre "
                f"ricerca per nome; serve il {spec.identifier_label}. "
                f"Ricerca manuale: {spec.registry_url}",
                metadata={"paese": spec.country},
            )
        handler = {
            "FR": self._search_fr,
            "NO": self._search_no,
            "FI": self._search_fi,
            "CZ": self._search_cz,
            "EE": self._search_ee,
            "CH": self._search_ch,
        }[spec.country]
        return handler(spec, value, self._limit(limit))  # type: ignore[operator]

    # -- FR -------------------------------------------------------------
    def _fr_query(
        self, spec: CountryRegistrySpec, query: str, limit: int
    ) -> tuple[list[dict[str, Any]], int | None, str, SourceResult | None]:
        url = (
            f"{spec.api_base_url}/search?"
            + urllib.parse.urlencode({"q": query, "per_page": limit})
        )
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return [], None, url, failure
        if not isinstance(payload, Mapping) or not isinstance(
            payload.get("results"), list
        ):
            return [], None, url, error_result(
                spec.source_id,
                "Annuaire des Entreprises: formato risposta inatteso "
                "(results assente); verifica manuale",
                metadata={"paese": "FR", "url_richiesta": url},
            )
        entities = [
            _parse_fr(spec, item)
            for item in payload["results"]
            if isinstance(item, Mapping)
        ]
        total = payload.get("total_results")
        return entities, int(total) if isinstance(total, int) else None, url, None

    def _lookup_fr(
        self, spec: CountryRegistrySpec, siren: str
    ) -> SourceResult[dict[str, Any]]:
        # Verificato live: q=siren:<n> da' 0 risultati; numero nudo +
        # filtro esatto lato client.
        entities, _total, url, failure = self._fr_query(spec, siren, 5)
        if failure is not None:
            return failure
        exact = [
            e for e in entities if e["identificativo"]["valore"] == siren
        ]
        return self._envelope(
            spec,
            query_type="identificativo",
            query_value=siren,
            entities=exact,
            total=len(exact),
            request_url=url,
            warnings=(
                []
                if exact
                else [
                    f"SIREN {siren} non presente tra i risultati "
                    "esatti dell'Annuaire des Entreprises"
                ]
            ),
        )

    def _search_fr(
        self, spec: CountryRegistrySpec, name: str, limit: int
    ) -> SourceResult[dict[str, Any]]:
        entities, total, url, failure = self._fr_query(spec, name, limit)
        if failure is not None:
            return failure
        return self._envelope(
            spec,
            query_type="nome",
            query_value=name,
            entities=entities[:limit],
            total=total,
            request_url=url,
        )

    # -- NO -------------------------------------------------------------
    def _lookup_no(
        self, spec: CountryRegistrySpec, orgnr: str
    ) -> SourceResult[dict[str, Any]]:
        url = f"{spec.api_base_url}/enheter/{orgnr}"
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return failure
        entities = (
            [_parse_no(spec, payload)] if isinstance(payload, Mapping) else []
        )
        return self._envelope(
            spec,
            query_type="identificativo",
            query_value=orgnr,
            entities=entities,
            total=len(entities),
            request_url=url,
        )

    def _search_no(
        self, spec: CountryRegistrySpec, name: str, limit: int
    ) -> SourceResult[dict[str, Any]]:
        url = (
            f"{spec.api_base_url}/enheter?"
            + urllib.parse.urlencode({"navn": name, "size": limit})
        )
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return failure
        items: list[Any] = []
        total: int | None = None
        if isinstance(payload, Mapping):
            embedded = payload.get("_embedded") or {}
            if isinstance(embedded, Mapping):
                items = embedded.get("enheter") or []
            page = payload.get("page") or {}
            if isinstance(page, Mapping) and isinstance(
                page.get("totalElements"), int
            ):
                total = page["totalElements"]
        entities = [
            _parse_no(spec, item) for item in items if isinstance(item, Mapping)
        ]
        return self._envelope(
            spec,
            query_type="nome",
            query_value=name,
            entities=entities[:limit],
            total=total if total is not None else len(entities),
            request_url=url,
        )

    # -- FI -------------------------------------------------------------
    def _fi_query(
        self, spec: CountryRegistrySpec, params: Mapping[str, str]
    ) -> tuple[list[dict[str, Any]], int | None, str, SourceResult | None]:
        url = (
            f"{spec.api_base_url}/companies?"
            + urllib.parse.urlencode(params)
        )
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return [], None, url, failure
        if not isinstance(payload, Mapping) or not isinstance(
            payload.get("companies"), list
        ):
            return [], None, url, error_result(
                spec.source_id,
                "PRH YTJ: formato risposta inatteso (companies "
                "assente); verifica manuale su ytj.fi",
                metadata={"paese": "FI", "url_richiesta": url},
            )
        entities = [
            _parse_fi(spec, item)
            for item in payload["companies"]
            if isinstance(item, Mapping)
        ]
        total = payload.get("totalResults")
        return entities, int(total) if isinstance(total, int) else None, url, None

    def _lookup_fi(
        self, spec: CountryRegistrySpec, business_id: str
    ) -> SourceResult[dict[str, Any]]:
        entities, _total, url, failure = self._fi_query(
            spec, {"businessId": business_id}
        )
        if failure is not None:
            return failure
        exact = [
            e
            for e in entities
            if e["identificativo"]["valore"] == business_id
        ]
        return self._envelope(
            spec,
            query_type="identificativo",
            query_value=business_id,
            entities=exact,
            total=len(exact),
            request_url=url,
        )

    def _search_fi(
        self, spec: CountryRegistrySpec, name: str, limit: int
    ) -> SourceResult[dict[str, Any]]:
        entities, total, url, failure = self._fi_query(spec, {"name": name})
        if failure is not None:
            return failure
        return self._envelope(
            spec,
            query_type="nome",
            query_value=name,
            entities=entities[:limit],
            total=total if total is not None else len(entities),
            request_url=url,
            warnings=[
                "attribuzione obbligatoria: dati PRH YTJ, CC BY 4.0"
            ],
        )

    # -- CZ -------------------------------------------------------------
    def _lookup_cz(
        self, spec: CountryRegistrySpec, ico: str
    ) -> SourceResult[dict[str, Any]]:
        url = f"{spec.api_base_url}/ekonomicke-subjekty/{ico}"
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return failure
        entities = (
            [_parse_cz(spec, payload)] if isinstance(payload, Mapping) else []
        )
        return self._envelope(
            spec,
            query_type="identificativo",
            query_value=ico,
            entities=entities,
            total=len(entities),
            request_url=url,
        )

    def _search_cz(
        self, spec: CountryRegistrySpec, name: str, limit: int
    ) -> SourceResult[dict[str, Any]]:
        url = f"{spec.api_base_url}/ekonomicke-subjekty/vyhledat"
        body = json.dumps(
            {"obchodniJmeno": name, "start": 0, "pocet": limit},
            ensure_ascii=False,
        ).encode("utf-8")
        response = post_bytes(
            self.http,
            url,
            body,
            headers={**self._headers(spec), "Content-Type": "application/json"},
        )
        status = response_status(response)
        if status == 404:
            return self._envelope(
                spec,
                query_type="nome",
                query_value=name,
                entities=[],
                total=0,
                request_url=url,
            )
        if not 200 <= status < 300:
            return self._failure(spec, response, url)
        try:
            payload = parse_json(response)
        except (TypeError, ValueError):
            return error_result(
                spec.source_id,
                "ARES: risposta non JSON valida; verifica manuale",
                metadata={"paese": "CZ", "url_richiesta": url},
            )
        items = []
        total: int | None = None
        if isinstance(payload, Mapping):
            items = payload.get("ekonomickeSubjekty") or []
            if isinstance(payload.get("pocetCelkem"), int):
                total = payload["pocetCelkem"]
        entities = [
            _parse_cz(spec, item) for item in items if isinstance(item, Mapping)
        ]
        return self._envelope(
            spec,
            query_type="nome",
            query_value=name,
            entities=entities[:limit],
            total=total if total is not None else len(entities),
            request_url=url,
        )

    # -- PL -------------------------------------------------------------
    def _lookup_pl(
        self,
        spec: CountryRegistrySpec,
        krs: str,
        register: str | None,
    ) -> SourceResult[dict[str, Any]]:
        chosen = (register or "").strip().upper()
        if chosen and chosen not in ("P", "S"):
            return error_result(
                spec.source_id,
                "registro KRS non valido: atteso P (imprenditori) o "
                "S (associazioni/fondazioni)",
                metadata={"paese": "PL"},
            )
        registers = [chosen] if chosen else ["P", "S"]
        last_url = ""
        for reg in registers:
            url = (
                f"{spec.api_base_url}/OdpisAktualny/{krs}?"
                + urllib.parse.urlencode({"rejestr": reg, "format": "json"})
            )
            last_url = url
            response = get_response(
                self.http, url, headers=self._headers(spec)
            )
            status = response_status(response)
            if status == 404:
                continue
            if status == 204:
                return self._envelope(
                    spec,
                    query_type="identificativo",
                    query_value=krs,
                    entities=[],
                    total=0,
                    request_url=url,
                    warnings=[
                        "KRS ha risposto senza contenuto (HTTP 204): "
                        "possibile entita' cancellata dal registro; "
                        "verificare l'estratto completo (OdpisPelny) "
                        "o la ricerca manuale prima di concludere"
                    ],
                )
            if not 200 <= status < 300:
                return self._failure(spec, response, url)
            try:
                payload = parse_json(response)
            except (TypeError, ValueError):
                return error_result(
                    spec.source_id,
                    "KRS: risposta non JSON valida; verifica manuale "
                    "su ekrs.ms.gov.pl",
                    metadata={"paese": "PL", "url_richiesta": url},
                )
            if not isinstance(payload, Mapping) or not isinstance(
                payload.get("odpis"), Mapping
            ):
                return error_result(
                    spec.source_id,
                    "KRS: formato estratto inatteso (odpis assente); "
                    "verifica manuale su ekrs.ms.gov.pl",
                    metadata={"paese": "PL", "url_richiesta": url},
                )
            return self._envelope(
                spec,
                query_type="identificativo",
                query_value=krs,
                entities=[_parse_pl(spec, payload)],
                total=1,
                request_url=url,
            )
        return self._envelope(
            spec,
            query_type="identificativo",
            query_value=krs,
            entities=[],
            total=0,
            request_url=last_url,
            warnings=[
                "numero KRS non trovato nei registri interrogati "
                f"({', '.join(registers)}); le ditte individuali sono "
                "in CEIDG, non in KRS"
            ],
        )

    # -- EE -------------------------------------------------------------
    def _ee_query(
        self, spec: CountryRegistrySpec, query: str
    ) -> tuple[list[dict[str, Any]], str, SourceResult | None]:
        url = f"{spec.api_base_url}/autocomplete?" + urllib.parse.urlencode(
            {"q": query}
        )
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return [], url, failure
        if (
            not isinstance(payload, Mapping)
            or str(payload.get("status") or "").upper() != "OK"
            or not isinstance(payload.get("data"), list)
        ):
            return [], url, error_result(
                spec.source_id,
                "e-Business Register EE: formato risposta inatteso "
                "(data assente); verifica manuale sul registro",
                metadata={"paese": "EE", "url_richiesta": url},
            )
        entities = [
            _parse_ee(spec, item)
            for item in payload["data"]
            if isinstance(item, Mapping)
        ]
        return entities, url, None

    def _lookup_ee(
        self, spec: CountryRegistrySpec, code: str
    ) -> SourceResult[dict[str, Any]]:
        entities, url, failure = self._ee_query(spec, code)
        if failure is not None:
            return failure
        # Il servizio e' una ricerca: la scheda vale solo se il codice
        # corrisponde esattamente, mai per ordine di lista.
        exact = [
            entity for entity in entities
            if entity["identificativo"]["valore"] == code
        ]
        return self._envelope(
            spec, query_type="identificativo", query_value=code,
            entities=exact, total=len(exact), request_url=url,
        )

    def _search_ee(
        self, spec: CountryRegistrySpec, name: str, limit: int
    ) -> SourceResult[dict[str, Any]]:
        entities, url, failure = self._ee_query(spec, name)
        if failure is not None:
            return failure
        return self._envelope(
            spec, query_type="nome", query_value=name,
            entities=entities[:limit],
            total=len(entities) if len(entities) > limit else None,
            request_url=url,
            warnings=(
                "il servizio restituisce al massimo una pagina di "
                "candidati: il totale del registro non e' dichiarato",
            ),
        )

    # -- CH (dormiente senza credenziali) --------------------------------
    def _ch_skipped(self, spec: CountryRegistrySpec) -> SourceResult[dict[str, Any]]:
        return skipped_result(
            spec.source_id,
            "Zefix (CH) dormiente: l'API ufficiale richiede credenziali "
            "gratuite rilasciate su richiesta dall'Ufficio federale di "
            "giustizia (senza: HTTP 401, verificato dal vivo). Nessuna "
            "richiesta fatta. Ricerca manuale: https://www.zefix.ch/",
            metadata={"paese": "CH", "richiede_credenziali": True},
        )

    def _lookup_ch(
        self, spec: CountryRegistrySpec, uid: str
    ) -> SourceResult[dict[str, Any]]:
        if not self.config.zefix_credentials:
            return self._ch_skipped(spec)
        url = f"{spec.api_base_url}/company/uid/{uid}"
        payload, failure = self._get_json(spec, url)
        if failure is not None:
            return failure
        items = payload if isinstance(payload, list) else [payload]
        entities = [
            _parse_ch(spec, item) for item in items if isinstance(item, Mapping)
        ]
        return self._envelope(
            spec,
            query_type="identificativo",
            query_value=uid,
            entities=entities,
            total=len(entities),
            request_url=url,
            warnings=[
                "parsing Zefix non verificato dal vivo con credenziali "
                "reali: controllare la scheda su zefix.ch"
            ],
        )

    def _search_ch(
        self, spec: CountryRegistrySpec, name: str, limit: int
    ) -> SourceResult[dict[str, Any]]:
        if not self.config.zefix_credentials:
            return self._ch_skipped(spec)
        url = f"{spec.api_base_url}/company/search"
        body = json.dumps(
            {"name": name, "maxEntries": limit}, ensure_ascii=False
        ).encode("utf-8")
        response = post_bytes(
            self.http,
            url,
            body,
            headers={**self._headers(spec), "Content-Type": "application/json"},
        )
        status = response_status(response)
        if status == 404:
            return self._envelope(
                spec,
                query_type="nome",
                query_value=name,
                entities=[],
                total=0,
                request_url=url,
            )
        if not 200 <= status < 300:
            return self._failure(spec, response, url)
        try:
            payload = parse_json(response)
        except (TypeError, ValueError):
            return error_result(
                spec.source_id,
                "Zefix: risposta non JSON valida; verifica manuale",
                metadata={"paese": "CH", "url_richiesta": url},
            )
        items = payload if isinstance(payload, list) else []
        entities = [
            _parse_ch(spec, item) for item in items if isinstance(item, Mapping)
        ]
        return self._envelope(
            spec,
            query_type="nome",
            query_value=name,
            entities=entities[:limit],
            total=len(entities),
            request_url=url,
            warnings=[
                "parsing Zefix non verificato dal vivo con credenziali "
                "reali: controllare la scheda su zefix.ch"
            ],
        )


def search_country_registry(
    http: HttpClient,
    country: str,
    query: str | None = None,
    *,
    identifier: str | None = None,
    limit: int | None = None,
    register: str | None = None,
    zefix_credentials: tuple[str, str] | None = None,
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita per la CLI: un paese, nome o identificativo."""
    config = CountryRegistriesConfig(zefix_credentials=zefix_credentials)
    return CountryRegistriesSource(http, config).search(
        country,
        query,
        identifier=identifier,
        limit=limit,
        register=register,
    )


__all__ = [
    "COUNTRY_REGISTRIES",
    "DEFAULT_LIMIT",
    "LIVE_VERIFIED_ON",
    "MAX_LIMIT",
    "CountryRegistriesConfig",
    "CountryRegistriesSource",
    "CountryRegistrySpec",
    "IdentifierError",
    "country_registry_spec",
    "list_country_registries",
    "looks_like_identifier",
    "normalize_identifier",
    "search_country_registry",
    "supported_countries",
]
