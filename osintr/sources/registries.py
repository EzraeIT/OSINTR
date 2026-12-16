"""Adapters for public company registries and registry directory metadata."""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..analysis.watchlist import assess_watchlist_matches
from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    parse_json,
    post_bytes,
    response_status,
    skipped_result,
)


DEFAULT_HEADERS = {"User-Agent": "osintr/1.0", "Accept": "application/json"}
EU_VIES = {
    "AT",
    "BE",
    "BG",
    "CY",
    "CZ",
    "DE",
    "DK",
    "EE",
    "EL",
    "GR",
    "ES",
    "FI",
    "FR",
    "HR",
    "HU",
    "IE",
    "IT",
    "LT",
    "LU",
    "LV",
    "MT",
    "NL",
    "PL",
    "PT",
    "RO",
    "SE",
    "SI",
    "SK",
    "XI",
}


GLOBAL_SOURCES = [
    ("IOSCO I-SCAN (avvisi di oltre 100 autorità)", "https://www.iosco.org/i-scan/"),
    ("GLEIF - ricerca LEI", "https://search.gleif.org/"),
    ("OpenCorporates", "https://opencorporates.com/"),
    ("OpenSanctions", "https://www.opensanctions.org/"),
    ("OFAC Sanctions List Search", "https://sanctionssearch.ofac.treas.gov/"),
    ("EU Financial Sanctions (FSF)", "https://www.sanctionsmap.eu/"),
]

# The directory is intentionally data-only.  It is a suggestion for manual
# verification, not a claim that any registry endpoint was queried.
# country -> (nome, registro imprese / ente, autorità finanziaria + lista avvisi)
COUNTRIES: dict[str, dict[str, Any]] = {
    "IT": {
        "name": "Italia",
        "registry": (
            "Registro Imprese (InfoCamere)",
            "https://www.registroimprese.it/",
        ),
        "regulator": (
            "Consob - avvisi ai risparmiatori",
            "https://www.consob.it/web/area-pubblica/avvisi-ai-risparmiatori",
        ),
        "also": [
            (
                "OAM - Organismo Agenti e Mediatori (VASP)",
                "https://www.organismo-am.it/",
            )
        ],
    },
    "ES": {
        "name": "España",
        "registry": ("Registro Mercantil Central", "https://www.rmc.es/"),
        "regulator": (
            "CNMV - advertencias al público",
            "https://www.cnmv.es/portal/Consultas/Listado-advertencias.aspx",
        ),
        "also": [
            (
                "Banco de España - registro de proveedores de cripto",
                "https://www.bde.es/",
            )
        ],
    },
    "PT": {
        "name": "Portugal",
        "registry": (
            "Registo Comercial / Portal da Empresa",
            "https://www.portaldaempresa.pt/",
        ),
        "regulator": ("CMVM - alertas", "https://www.cmvm.pt/"),
        "also": [
            (
                "Banco de Portugal - registo de ativos virtuais",
                "https://www.bportugal.pt/",
            )
        ],
    },
    "FR": {
        "name": "France",
        "registry": (
            "Infogreffe / Annuaire des Entreprises",
            "https://annuaire-entreprises.data.gouv.fr/",
        ),
        "regulator": (
            "AMF - listes noires",
            "https://www.amf-france.org/fr/espace-epargnants/proteger-son-epargne/listes-noires-et-mises-en-garde",
        ),
    },
    "DE": {
        "name": "Deutschland",
        "registry": ("Handelsregister", "https://www.handelsregister.de/"),
        "regulator": (
            "BaFin - Verbraucherwarnungen",
            "https://www.bafin.de/DE/Verbraucher/Verbraucher_node.html",
        ),
    },
    "NL": {
        "name": "Nederland",
        "registry": ("KvK Handelsregister", "https://www.kvk.nl/"),
        "regulator": (
            "AFM - waarschuwingslijst",
            "https://www.afm.nl/nl-nl/consumenten/",
        ),
    },
    "BE": {
        "name": "Belgique/België",
        "registry": ("BCE/KBO", "https://kbopub.economie.fgov.be/"),
        "regulator": ("FSMA - mises en garde", "https://www.fsma.be/"),
    },
    "IE": {
        "name": "Ireland",
        "registry": ("CRO", "https://core.cro.ie/"),
        "regulator": (
            "Central Bank - unauthorised firms",
            "https://www.centralbank.ie/consumer-hub/warnings",
        ),
    },
    "GB": {
        "name": "United Kingdom",
        "registry": (
            "Companies House",
            "https://find-and-update.company-information.service.gov.uk/",
        ),
        "regulator": (
            "FCA - Warning List",
            "https://www.fca.org.uk/scamsmart/warning-list",
        ),
    },
    "CH": {
        "name": "Schweiz/Suisse",
        "registry": ("Zefix", "https://www.zefix.ch/"),
        "regulator": (
            "FINMA - warning list",
            "https://www.finma.ch/en/finma-public/warning-list/",
        ),
    },
    "AT": {
        "name": "Österreich",
        "registry": ("Firmenbuch", "https://www.justiz.gv.at/"),
        "regulator": ("FMA - Warnungen", "https://www.fma.gv.at/"),
    },
    "LU": {
        "name": "Luxembourg",
        "registry": ("RCS Luxembourg", "https://www.lbr.lu/"),
        "regulator": ("CSSF - warnings", "https://www.cssf.lu/en/warnings/"),
    },
    "MT": {
        "name": "Malta",
        "registry": ("Malta Business Registry", "https://mbr.mt/"),
        "regulator": ("MFSA - public warnings", "https://www.mfsa.mt/"),
    },
    "CY": {
        "name": "Cyprus",
        "registry": (
            "Dept. of Registrar of Companies",
            "https://efiling.drcor.mcit.gov.cy/",
        ),
        "regulator": (
            "CySEC - warnings",
            "https://www.cysec.gov.cy/en-GB/public-info/warnings/",
        ),
    },
    "LT": {
        "name": "Lietuva",
        "registry": ("Registrų centras", "https://www.registrucentras.lt/"),
        "regulator": ("Lietuvos bankas - warnings", "https://www.lb.lt/"),
    },
    "EE": {
        "name": "Eesti",
        "registry": ("e-Business Register", "https://ariregister.rik.ee/"),
        "regulator": ("Finantsinspektsioon", "https://www.fi.ee/"),
    },
    "PL": {
        "name": "Polska",
        "registry": ("KRS", "https://ekrs.ms.gov.pl/"),
        "regulator": (
            "KNF - ostrzeżenia",
            "https://www.knf.gov.pl/dla_konsumenta/ostrzezenia_publiczne",
        ),
    },
    "CZ": {
        "name": "Česko",
        "registry": ("Obchodní rejstřík", "https://or.justice.cz/"),
        "regulator": ("ČNB - varování", "https://www.cnb.cz/"),
    },
    "SE": {
        "name": "Sverige",
        "registry": ("Bolagsverket", "https://bolagsverket.se/"),
        "regulator": ("Finansinspektionen - varningslista", "https://www.fi.se/"),
    },
    "DK": {
        "name": "Danmark",
        "registry": ("CVR", "https://datacvr.virk.dk/"),
        "regulator": ("Finanstilsynet - warnings", "https://www.finanstilsynet.dk/"),
    },
    "NO": {
        "name": "Norge",
        "registry": ("Brønnøysundregistrene", "https://www.brreg.no/"),
        "regulator": ("Finanstilsynet - advarsler", "https://www.finanstilsynet.no/"),
    },
    "FI": {
        "name": "Suomi",
        "registry": ("PRH / YTJ", "https://www.ytj.fi/"),
        "regulator": ("FIN-FSA - warnings", "https://www.finanssivalvonta.fi/"),
    },
    "GR": {
        "name": "Ελλάδα",
        "registry": ("GEMI", "https://www.businessportal.gr/"),
        "regulator": ("HCMC - warnings", "https://www.hcmc.gr/"),
    },
    "US": {
        "name": "United States",
        "registry": (
            "SEC EDGAR + Secretary of State del singolo Stato",
            "https://www.sec.gov/edgar/search/",
        ),
        "regulator": (
            "FINRA BrokerCheck / SEC / CFTC",
            "https://brokercheck.finra.org/",
        ),
        "also": [
            (
                "FinCEN - MSB Registrant Search",
                "https://www.fincen.gov/msb-registrant-search",
            ),
            ("FTC Consumer Sentinel / IC3 (FBI)", "https://www.ic3.gov/"),
        ],
    },
    "CA": {
        "name": "Canada",
        "registry": (
            "Corporations Canada + registri provinciali",
            "https://ised-isde.canada.ca/cc/lgcy/fdrlCrpSrch.html",
        ),
        "regulator": (
            "CSA - Investor alerts",
            "https://www.securities-administrators.ca/",
        ),
    },
    "MX": {
        "name": "México",
        "registry": (
            "RPC / Registro Público de Comercio",
            "https://rpc.economia.gob.mx/",
        ),
        "regulator": (
            "CNBV - listado de entidades no autorizadas",
            "https://www.gob.mx/cnbv",
        ),
    },
    "BR": {
        "name": "Brasil",
        "registry": (
            "Receita Federal - consulta CNPJ",
            "https://solucoes.receita.fazenda.gov.br/Servicos/cnpjreva/Cnpjreva_Solicitacao.asp",
        ),
        "regulator": (
            "CVM - alertas",
            "https://www.gov.br/cvm/pt-br/assuntos/noticias",
        ),
        "also": [
            (
                "Banco Central do Brasil - instituições autorizadas",
                "https://www.bcb.gov.br/",
            )
        ],
    },
    "AR": {
        "name": "Argentina",
        "registry": (
            "Inspección General de Justicia",
            "https://www.argentina.gob.ar/justicia/igj",
        ),
        "regulator": ("CNV - alertas", "https://www.argentina.gob.ar/cnv"),
    },
    "CL": {
        "name": "Chile",
        "registry": (
            "Registro de Empresas y Sociedades",
            "https://www.registrodeempresasysociedades.cl/",
        ),
        "regulator": ("CMF - alertas", "https://www.cmfchile.cl/"),
    },
    "CO": {
        "name": "Colombia",
        "registry": ("RUES", "https://www.rues.org.co/"),
        "regulator": (
            "Superfinanciera - alertas",
            "https://www.superfinanciera.gov.co/",
        ),
    },
    "AU": {
        "name": "Australia",
        "registry": ("ASIC Connect / ABN Lookup", "https://abr.business.gov.au/"),
        "regulator": (
            "ASIC - investor alert list",
            "https://asic.gov.au/online-services/search-asics-registers/",
        ),
    },
    "NZ": {
        "name": "New Zealand",
        "registry": (
            "NZ Companies Office",
            "https://companies-register.companiesoffice.govt.nz/",
        ),
        "regulator": ("FMA - warnings", "https://www.fma.govt.nz/"),
    },
    "SG": {
        "name": "Singapore",
        "registry": ("ACRA BizFile+", "https://www.acra.gov.sg/"),
        "regulator": (
            "MAS - Investor Alert List",
            "https://www.mas.gov.sg/investor-alert-list",
        ),
    },
    "HK": {
        "name": "Hong Kong",
        "registry": ("Companies Registry", "https://www.cr.gov.hk/"),
        "regulator": (
            "SFC - Suspicious websites/entities",
            "https://www.sfc.hk/en/Alerts",
        ),
    },
    "JP": {
        "name": "日本",
        "registry": (
            "Corporate Number Publication Site",
            "https://www.houjin-bangou.nta.go.jp/",
        ),
        "regulator": ("FSA - unregistered firms", "https://www.fsa.go.jp/en/"),
    },
    "KR": {
        "name": "대한민국",
        "registry": ("Korea Business Registry", "https://www.iros.go.kr/"),
        "regulator": ("FSS - warnings", "https://english.fss.or.kr/"),
    },
    "IN": {
        "name": "India",
        "registry": ("MCA - company master data", "https://www.mca.gov.in/"),
        "regulator": ("SEBI - investor alerts", "https://www.sebi.gov.in/"),
    },
    "AE": {
        "name": "United Arab Emirates",
        "registry": (
            "Registri per free zone / Dept. of Economy",
            "https://www.moec.gov.ae/",
        ),
        "regulator": ("SCA / DFSA / VARA - elenchi", "https://www.sca.gov.ae/"),
    },
    "TR": {
        "name": "Türkiye",
        "registry": ("MERSIS", "https://mersis.gtb.gov.tr/"),
        "regulator": ("SPK - uyarılar", "https://www.spk.gov.tr/"),
    },
    "ZA": {
        "name": "South Africa",
        "registry": ("CIPC", "https://www.cipc.co.za/"),
        "regulator": (
            "FSCA - warnings",
            "https://www.fsca.co.za/Regulatory-Frameworks/Pages/Warnings.aspx",
        ),
    },
    "NG": {
        "name": "Nigeria",
        "registry": ("CAC", "https://search.cac.gov.ng/"),
        "regulator": ("SEC Nigeria - public notices", "https://sec.gov.ng/"),
    },
    "SC": {
        "name": "Seychelles",
        "registry": ("FSA Seychelles", "https://www.fsaseychelles.sc/"),
        "regulator": ("FSA Seychelles - licenziati", "https://www.fsaseychelles.sc/"),
    },
    "VC": {
        "name": "St Vincent e Grenadine",
        "registry": ("FSA SVG", "https://svgfsa.com/"),
        "regulator": ("FSA SVG", "https://svgfsa.com/"),
    },
    "VG": {
        "name": "British Virgin Islands",
        "registry": ("BVI FSC", "https://www.bvifsc.vg/"),
        "regulator": ("BVI FSC", "https://www.bvifsc.vg/"),
    },
    "KY": {
        "name": "Cayman Islands",
        "registry": ("CIMA / General Registry", "https://www.cima.ky/"),
        "regulator": ("CIMA", "https://www.cima.ky/"),
    },
}
OFFSHORE_FREQUENT = {"SC", "VC", "VG", "KY", "BZ", "MH", "WS", "VU", "LC", "KN"}
TLD_COUNTRY = {
    "it": "IT",
    "es": "ES",
    "pt": "PT",
    "fr": "FR",
    "de": "DE",
    "nl": "NL",
    "be": "BE",
    "ie": "IE",
    "uk": "GB",
    "ch": "CH",
    "at": "AT",
    "se": "SE",
    "dk": "DK",
    "no": "NO",
    "fi": "FI",
    "pl": "PL",
    "cz": "CZ",
    "gr": "GR",
    "us": "US",
    "ca": "CA",
    "mx": "MX",
    "br": "BR",
    "ar": "AR",
    "cl": "CL",
    "co": "CO",
    "au": "AU",
    "nz": "NZ",
    "sg": "SG",
    "hk": "HK",
    "jp": "JP",
    "kr": "KR",
    "in": "IN",
    "ae": "AE",
    "tr": "TR",
    "za": "ZA",
    "ng": "NG",
    "sc": "SC",
    "vg": "VG",
    "ky": "KY",
}


@dataclass(frozen=True)
class RegistryConfig:
    user_agent: str = "osintr/1.0"


def normalize_country(country: str | None) -> str:
    value = (country or "").strip().upper()
    return {"UK": "GB", "EL": "GR"}.get(value, value)


def country_from_vat(vat: str | None) -> str:
    value = re.sub(r"\s", "", vat or "").upper()
    return normalize_country(value[:2]) if value[:2].isalpha() else ""


def country_from_domain(domain: str | None) -> str:
    return TLD_COUNTRY.get((domain or "").rsplit(".", 1)[-1].lower(), "")


def verification_sources(country: str | None) -> list[tuple[str, str]]:
    cc = normalize_country(country)
    output: list[tuple[str, str]] = []
    info = COUNTRIES.get(cc)
    if info:
        output.extend(
            [
                (f"{info['registry'][0]} ({info['name']})", info["registry"][1]),
                (f"{info['regulator'][0]} ({info['name']})", info["regulator"][1]),
            ]
        )
    output.extend(GLOBAL_SOURCES)
    return output


def _clean(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return None if not value or value.strip() in ("---", "") else value.strip()


@dataclass
class RegistrySources:
    http: HttpClient
    config: RegistryConfig = field(default_factory=RegistryConfig)

    def _headers(self) -> dict[str, str]:
        return {**DEFAULT_HEADERS, "User-Agent": self.config.user_agent}

    def vies(self, country: str, number: str) -> SourceResult[dict[str, Any] | None]:
        source_id = "vies"
        requested = normalize_country(country)
        code = "EL" if requested == "GR" else requested
        response = get_response(
            self.http,
            f"https://ec.europa.eu/taxation_customs/vies/rest-api/ms/{code}/vat/{number}",
            headers=self._headers(),
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, dict) or "isValid" not in payload:
                return error_result(source_id, "risposta VIES priva di isValid")
            data = {
                "valid": bool(payload.get("isValid")),
                "name": _clean(payload.get("name")),
                "address": _clean(payload.get("address")),
                "country": code,
                "country_code": code,
                "number": number,
                "vat_number": payload.get("vatNumber") or number,
                "request_date": payload.get("requestDate"),
                "_source": "VIES (servizio ufficiale Commissione Europea)",
                "_note": "alcuni stati membri non espongono nome/indirizzo tramite VIES anche per partite IVA valide",
            }
            return ok_result(source_id, data, raw=payload)
        except (TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def _cnpj_data(
        self,
        payload: dict[str, Any],
        digits: str,
        source_label: str,
        *,
        fallback_note: str = "",
        cache_note: str = "",
    ) -> dict[str, Any]:
        address = ", ".join(
            str(part).strip()
            for part in (
                payload.get("logradouro"),
                payload.get("numero"),
                payload.get("bairro"),
                payload.get("municipio"),
                payload.get("uf"),
                payload.get("cep"),
            )
            if part not in (None, "")
        )
        data: dict[str, Any] = {
            "found": True,
            "cnpj": digits,
            "name": payload.get("razao_social"),
            "razao_social": payload.get("razao_social"),
            "trade_name": payload.get("nome_fantasia"),
            "nome_fantasia": payload.get("nome_fantasia"),
            "status": payload.get("descricao_situacao_cadastral"),
            "situacao_cadastral": payload.get("descricao_situacao_cadastral"),
            "opened": payload.get("data_inicio_atividade"),
            "data_inicio_atividade": payload.get("data_inicio_atividade"),
            "data_situacao_cadastral": payload.get("data_situacao_cadastral"),
            "cnae": payload.get("cnae_fiscal_descricao"),
            "cnae_principal": payload.get("cnae_fiscal_descricao"),
            "capital": payload.get("capital_social"),
            "capital_social": payload.get("capital_social"),
            "endereco": address,
            "address": address,
            "email": payload.get("email"),
            "telefone": payload.get("ddd_telefone_1") or payload.get("telefone_1"),
            "ddd_telefone_1": payload.get("ddd_telefone_1"),
            "ddd_telefone_2": payload.get("ddd_telefone_2"),
            "complemento": payload.get("complemento"),
            "socios": [
                {
                    "nome": partner.get("nome_socio"),
                    "qualificacao": partner.get("qualificacao_socio"),
                    "data_entrada": partner.get("data_entrada_sociedade"),
                    # Socio persona giuridica: il CNPJ (pubblico) fa
                    # avanzare la cascata; il CPF mascherato non si conserva.
                    "cnpj": (
                        re.sub(r"\D", "", str(partner.get("cnpj_cpf_do_socio") or ""))
                        if len(re.sub(r"\D", "", str(partner.get("cnpj_cpf_do_socio") or ""))) == 14
                        else None
                    ),
                    "identificador_socio": partner.get("identificador_de_socio"),
                    # Rappresentante legale annidato: soggetto distinto
                    # dal socio, conservato per vista normalizzata.
                    "nome_representante_legal": partner.get(
                        "nome_representante_legal"
                    ),
                    "qualificacao_representante_legal": partner.get(
                        "qualificacao_representante_legal"
                    ),
                }
                for partner in (
                    payload.get("qsa")
                    if isinstance(payload.get("qsa"), list) else []
                )
                if isinstance(partner, dict)
            ],
            "uf": payload.get("uf"),
            "logradouro": payload.get("logradouro"),
            "numero": payload.get("numero"),
            "bairro": payload.get("bairro"),
            "municipio": payload.get("municipio"),
            "cep": payload.get("cep"),
            "_source": source_label,
        }
        notes = [note for note in (fallback_note, cache_note) if note]
        if notes:
            data["_note"] = " ".join(notes)
        return data

    def cnpj(self, cnpj: str) -> SourceResult[dict[str, Any] | None]:
        """CNPJ: BrasilAPI, retry rete, fallback Minha Receita.

        Minha Receita espone lo stesso schema Receita Federal senza
        chiave (GET https://minhareceita.org/{cnpj}); viene usata solo
        se BrasilAPI e' irraggiungibile/429/5xx o non trova il CNPJ.
        Nessun dato viene inventato: fonte e fallback sono dichiarati.
        """
        source_id = "brasilapi_cnpj"
        digits = re.sub(r"\D", "", cnpj or "")
        if len(digits) != 14:
            return error_result(source_id, "CNPJ deve contenere 14 cifre")
        attempts: list[dict[str, Any]] = []
        endpoints = (
            (
                "brasilapi",
                "BrasilAPI / Receita Federal (registro pubblico brasiliano)",
                f"https://brasilapi.com.br/api/cnpj/v1/{digits}",
            ),
            (
                "minhareceita",
                "Minha Receita / Receita Federal (fallback pubblico, stesso schema)",
                f"https://minhareceita.org/{digits}",
            ),
        )
        primary_not_found = False
        for index, (provider, label, url) in enumerate(endpoints):
            # Retry solo su guasti di rete/temporanei: un 404 non si
            # ritenta sullo stesso provider, passa al fallback.
            for retry in range(2):
                response = get_response(self.http, url, headers=self._headers())
                status = response_status(response)
                headers = getattr(response, "headers", {}) or {}
                stale = str(headers.get("x-osintr-cache-stale") or "") == "1"
                attempts.append(
                    {
                        "provider": provider,
                        "tentativo": retry + 1,
                        "http_status": status,
                        "cache_scaduta_usata": stale,
                    }
                )
                if status == 404:
                    if index == 0:
                        primary_not_found = True
                        break
                    return ok_result(
                        source_id,
                        {
                            "found": False,
                            "cnpj": digits,
                            "_source": label,
                            "_note": "CNPJ non trovato in BrasilAPI ne' in Minha Receita",
                        },
                        metadata={"tentativi_registro": attempts},
                    )
                if status == 429:
                    break  # quota/frequenza: fallback, mai retry immediato
                if status == 0 or status >= 500:
                    if retry == 0:
                        time.sleep(0.5)
                        continue
                    break
                failure: SourceResult[Any] | None = http_failure(source_id, response)
                if failure is not None:
                    break
                try:
                    payload = parse_json(response)
                except (TypeError, ValueError):
                    break
                if not isinstance(payload, dict) or not payload.get("cnpj"):
                    if index == 0:
                        primary_not_found = True
                        break
                    return ok_result(
                        source_id,
                        {
                            "found": False,
                            "cnpj": digits,
                            "_source": label,
                            "_note": "CNPJ non trovato nel registro (fallback)",
                        },
                        metadata={"tentativi_registro": attempts},
                    )
                payload_digits = re.sub(r"\D", "", str(payload.get("cnpj") or ""))
                if payload_digits and payload_digits != digits:
                    break
                fallback_note = (
                    "BrasilAPI non ha restituito la scheda: dati dal fallback "
                    "pubblico Minha Receita, stesso schema Receita Federal."
                    if index
                    else ""
                )
                cache_note = (
                    "Servizio irraggiungibile: usata copia in cache locale "
                    "scaduta del registro; verificare aggiornamento prima di "
                    "usarla come prova attuale."
                    if stale
                    else ""
                )
                return ok_result(
                    source_id,
                    self._cnpj_data(
                        payload,
                        digits,
                        label,
                        fallback_note=fallback_note,
                        cache_note=cache_note,
                    ),
                    raw=payload,
                    metadata={
                        "tentativi_registro": attempts,
                        "provider_registro": provider,
                        "fallback_usato": bool(index),
                        "cache_scaduta_usata": stale,
                    },
                )
        if primary_not_found:
            return ok_result(
                source_id,
                {
                    "found": False,
                    "cnpj": digits,
                    "_note": (
                        "CNPJ non trovato in BrasilAPI; fallback Minha Receita "
                        "non raggiungibile, assenza non confermata dalla seconda fonte"
                    ),
                },
                metadata={"tentativi_registro": attempts},
            )
        return error_result(
            source_id,
            "Registro CNPJ non raggiungibile: BrasilAPI e fallback pubblico "
            "Minha Receita non hanno risposto dopo retry (possibile rete "
            "IPv6 non instradata/Errno 113 su iSH o servizio temporaneamente "
            "irraggiungibile). Dati societari e correlazioni da registro non "
            "calcolabili in questa scansione; riprova con rete diversa o "
            "piu' tardi. Nessun dato societario inventato.",
            metadata={"tentativi_registro": attempts},
        )


    # -- Ponte nome/marchio -> registro Brasile (v0.18.10) -------------
    # Casa dos Dados espone una ricerca pubblica gratuita (senza chiave)
    # sulla base aperta Receita Federal: POST /v5/public/cnpj/pesquisa
    # con filtro nome_empresa. Verificato live 2026-12-15: "QZX LOTTERIA"
    # -> 4 CNPJ ATIVA (matriz/filial QZX LOTTERIA LTDA + 2 SPE);
    # "QZX CLUB" -> 0. BrasilAPI/Minha Receita restano lookup per CNPJ:
    # qui si trovano solo i CNPJ candidati, la scheda completa (soci,
    # telefono) la fa poi la cascata sul CNPJ accettato.
    _BR_LEGAL_SUFFIXES = frozenset({
        "LTDA", "SA", "S/A", "EIRELI", "ME", "EPP", "MEI", "SPE",
        "SS", "SLU", "EI",
    })
    _BR_GENERIC_TOKENS = frozenset({
        "CLUB", "CLUBE", "GROUP", "GRUPO", "HOLDING", "PARTICIPACOES",
        "EMPREENDIMENTOS", "COMERCIO", "SERVICOS", "BRASIL", "BRAZIL",
    })

    @classmethod
    def _br_tokens(cls, text: Any) -> list[str]:
        import unicodedata

        plain = unicodedata.normalize("NFKD", str(text or ""))
        plain = "".join(c for c in plain if not unicodedata.combining(c))
        return [
            token for token in re.findall(r"[A-Z0-9]+", plain.upper())
            if token not in cls._BR_LEGAL_SUFFIXES
        ]

    def brazil_name_search(
        self, name: str
    ) -> SourceResult[dict[str, Any] | None]:
        """Nome/marchio -> CNPJ candidati (Casa dos Dados / Receita).

        Accettazione forte, mai omonimia debole: candidato accettato
        solo se ragione sociale o nome fantasia contiene TUTTI i token
        della query (o match esatto), e il totale non e' ambiguo
        (>20 risultati senza match esatto = degraded, nessun CNPJ in
        cascata). Query con soli token generici/corti: skipped.
        """
        source_id = "brazil_name_search"
        query = re.sub(r"\s+", " ", str(name or "")).strip()
        tokens = self._br_tokens(query)
        distinctive = [
            t for t in tokens
            if t not in self._BR_GENERIC_TOKENS and len(t) >= 3
        ]
        if not tokens or not distinctive or (
            len(tokens) == 1 and len(tokens[0]) < 6
        ):
            from ._common import skipped_result

            return skipped_result(
                source_id,
                "nome troppo generico/corto per cercare nel registro "
                "brasiliano senza omonimie",
                data={"query": query, "candidates": [],
                      "accepted_cnpjs": [], "degraded": True},
            )
        variants = [query]
        upper = query.upper()
        for a, b in (("LOTTERIA", "LOTERIA"), ("LOTERIA", "LOTTERIA")):
            if a in upper:
                variants.append(re.sub(a, b, upper))
        url = "https://api.casadosdados.com.br/v5/public/cnpj/pesquisa"
        attempts: list[dict[str, Any]] = []
        payload: dict[str, Any] | None = None
        used_variant = query
        rate_limited = False
        # ATIVA prima (meno omonimie); se zero, riprova senza filtro
        # situazione: una societa' baixada resta un collegamento reale.
        for variant in variants:
            for ativa_only in (True, False):
                body: dict[str, Any] = {
                    "nome_empresa": [variant],
                    "limite": 20,
                    "pagina": 1,
                }
                if ativa_only:
                    body["situacao_cadastral"] = ["ATIVA"]
                for retry in range(2):
                    response = post_bytes(
                        self.http, url,
                        json.dumps(body).encode("utf-8"),
                        headers={**self._headers(),
                                 "Content-Type": "application/json"},
                    )
                    status = response_status(response)
                    attempts.append({
                        "variante": variant, "solo_ativa": ativa_only,
                        "tentativo": retry + 1, "http_status": status,
                    })
                    if status == 429:
                        rate_limited = True
                        break
                    if status == 0 or status >= 500:
                        if retry == 0:
                            time.sleep(0.5)
                        continue
                    if not 200 <= status < 300:
                        break
                    try:
                        parsed = parse_json(response)
                    except (TypeError, ValueError):
                        continue
                    if isinstance(parsed, dict) and "cnpjs" in parsed:
                        payload = parsed
                        used_variant = variant
                    break
                if rate_limited:
                    break
                if payload is not None and int(payload.get("total") or 0) > 0:
                    break
                payload = None
            if payload is not None or rate_limited:
                break
        if payload is None:
            # Ultima risposta valida con total=0 non e' un errore: ma
            # qui payload None significa nessuna risposta utilizzabile
            # oppure zero su tutte le varianti/filtri. Distingui: se
            # almeno un tentativo ha avuto HTTP 200, e' "non trovato".
            if any(a["http_status"] == 200 for a in attempts):
                return ok_result(source_id, {
                    "query": query, "variants_tried": variants,
                    "total": 0, "candidates": [], "accepted_cnpjs": [],
                    "degraded": False,
                    "_source": "Casa dos Dados / Receita Federal "
                               "(ricerca pubblica per nome)",
                    "_note": "nessuna societa' brasiliana con questo "
                             "nome/marchio nella base Receita aperta",
                }, metadata={"tentativi_registro": attempts})
            return error_result(
                source_id,
                "Ricerca nome nel registro brasiliano (Casa dos Dados) "
                "non raggiungibile dopo retry: ponte nome->CNPJ non "
                "verificabile in questa scansione, nessun CNPJ inventato.",
                data={"query": query, "candidates": [],
                      "accepted_cnpjs": [], "degraded": True},
                metadata={"tentativi_registro": attempts},
            )
        total = int(payload.get("total") or 0)
        query_tokens = set(self._br_tokens(used_variant))
        candidates: list[dict[str, Any]] = []
        for item in payload.get("cnpjs") or []:
            if not isinstance(item, dict):
                continue
            razao = str(item.get("razao_social") or "")
            fantasia = str(item.get("nome_fantasia") or "")
            razao_tokens = set(self._br_tokens(razao))
            fantasia_tokens = set(self._br_tokens(fantasia))
            exact = (
                razao_tokens == query_tokens
                or fantasia_tokens == query_tokens
            )
            all_tokens = bool(query_tokens) and (
                query_tokens <= razao_tokens
                or query_tokens <= fantasia_tokens
            )
            situacao = item.get("situacao_cadastral") or {}
            candidates.append({
                "cnpj": re.sub(r"\D", "", str(item.get("cnpj") or "")),
                "razao_social": razao,
                "nome_fantasia": fantasia,
                "situacao_cadastral": (
                    situacao.get("situacao_atual")
                    if isinstance(situacao, dict) else situacao
                ),
                "match": "exact" if exact else (
                    "all_tokens" if all_tokens else "weak"),
                "accepted": False,
                "reason": "",
            })
        # Totale ambiguo: entrano solo i match esatti, gli altri
        # all_tokens restano omonimie non risolvibili.
        ambiguous = total > 20
        accepted: list[str] = []
        for cand in sorted(
            candidates,
            key=lambda c: (c["match"] != "exact", c["razao_social"]),
        ):
            if ambiguous and cand["match"] != "exact":
                cand["reason"] = (
                    f"omonimia ambigua: {total} societa' con questo "
                    "nome, nessun match esatto: non entra in cascata")
            elif cand["match"] == "weak":
                cand["reason"] = (
                    "match debole: ragione sociale/fantasia non contiene "
                    "tutti i token del nome cercato")
            elif len(accepted) >= 10:
                cand["reason"] = "oltre il tetto di 10 CNPJ accettati"
            elif len(cand["cnpj"]) != 14:
                cand["reason"] = "CNPJ candidato malformato"
            else:
                cand["accepted"] = True
                cand["reason"] = (
                    "match esatto nome/marchio nel registro Receita"
                    if cand["match"] == "exact" else
                    "ragione sociale/fantasia contiene tutti i token "
                    "del nome cercato, totale non ambiguo")
                accepted.append(cand["cnpj"])
        degraded = bool(ambiguous or (total > 0 and not accepted))
        data = {
            "query": query,
            "variant_used": used_variant,
            "variants_tried": variants,
            "total": total,
            "candidates": candidates,
            "accepted_cnpjs": accepted,
            "degraded": degraded,
            "_source": "Casa dos Dados / Receita Federal "
                       "(ricerca pubblica per nome, base aperta)",
            "_note": (
                "CNPJ candidati da nome/marchio: collegamento da "
                "verificare con la scheda registro completa (soci, "
                "telefono, indirizzo), non prova di stessa gestione."
            ),
        }
        if degraded:
            from ._common import degraded_result

            return degraded_result(
                source_id,
                "registro brasiliano: candidati ambigui/deboli per "
                f"'{query}' (totale {total}), nessun CNPJ accettato "
                "in cascata senza contesto forte",
                data, raw=payload,
                metadata={"tentativi_registro": attempts},
            )
        return ok_result(
            source_id, data, raw=payload,
            metadata={"tentativi_registro": attempts},
        )

    def gleif(self, name: str) -> SourceResult[list[dict[str, Any]]]:
        source_id = "gleif"
        response = get_response(
            self.http,
            "https://api.gleif.org/api/v1/lei-records",
            headers=self._headers(),
            params={"filter[entity.legalName]": name, "page[size]": 5},
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            output: list[dict[str, Any]] = []
            for record in payload.get("data", []):
                attributes = record.get("attributes", {})
                entity = attributes.get("entity", {})
                output.append(
                    {
                        "lei": attributes.get("lei"),
                        "name": (entity.get("legalName") or {}).get("name"),
                        "status": entity.get("status"),
                        "jurisdiction": entity.get("jurisdiction"),
                        "country": (entity.get("legalAddress") or {}).get("country"),
                        "registered_as": entity.get("registeredAs"),
                    }
                )
            return ok_result(source_id, output, raw=payload)
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    # -- optional keyed registries and RDAP (legacy ``osintr_ext.entity``) ----
    def opencorporates(
        self, name: str, key: str | None, jurisdiction: str | None = None
    ) -> SourceResult[list[dict[str, Any]]]:
        source_id = "opencorporates"
        if not key:
            return skipped_result(source_id, "OPENCORPORATES_API_KEY non impostata")
        params: dict[str, object] = {"q": name, "api_token": key}
        if jurisdiction:
            params["jurisdiction_code"] = jurisdiction.lower()
        response = get_response(
            self.http,
            "https://api.opencorporates.com/v0.4/companies/search",
            headers=self._headers(),
            params=params,
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            companies = ((payload or {}).get("results") or {}).get("companies", [])
            output = []
            for item in companies[:5]:
                company = item.get("company", {})
                output.append(
                    {
                        "name": company.get("name"),
                        "number": company.get("company_number"),
                        "jurisdiction": company.get("jurisdiction_code"),
                        "incorporated": company.get("incorporation_date"),
                        "status": company.get("current_status"),
                    }
                )
            return ok_result(source_id, output, raw=payload)
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def companies_house(
        self, name: str, key: str | None
    ) -> SourceResult[list[dict[str, Any]]]:
        source_id = "companies_house"
        if not key:
            return skipped_result(source_id, "COMPANIES_HOUSE_KEY non impostata")
        token = base64.b64encode(f"{key}:".encode()).decode()
        response = get_response(
            self.http,
            "https://api.company-information.service.gov.uk/search/companies",
            headers={**self._headers(), "Authorization": f"Basic {token}"},
            params={"q": name, "items_per_page": 5},
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            return ok_result(
                source_id,
                [
                    {
                        "name": item.get("title"),
                        "number": item.get("company_number"),
                        "status": item.get("company_status"),
                        "incorporated": item.get("date_of_creation"),
                    }
                    for item in (payload or {}).get("items", [])
                ],
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def opensanctions(
        self,
        name: str,
        key: str | None,
        *,
        country: str | None = None,
        entity_type: str | None = None,
        date_of_birth: str | None = None,
        identifiers: Any = None,
    ) -> SourceResult[dict[str, Any]]:
        source_id = "opensanctions"
        if not key:
            return skipped_result(source_id, "OPENSANCTIONS_API_KEY non impostata")
        schema = "Person" if str(entity_type or "").lower() in {
            "person", "individual", "persona"
        } else "Company"
        properties: dict[str, list[str]] = {"name": [name]}
        if country:
            properties["country"] = [str(country).upper()]
        if date_of_birth:
            properties["birthDate"] = [str(date_of_birth)]
        body = json.dumps(
            {"queries": {"q1": {"schema": schema, "properties": properties}}}
        ).encode()
        response = post_bytes(
            self.http,
            "https://api.opensanctions.org/match/default",
            body,
            headers={
                **self._headers(),
                "Content-Type": "application/json",
                "Authorization": f"ApiKey {key}",
            },
        )
        failure: SourceResult[Any] | None = http_failure(source_id, response)
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, dict):
                raise ValueError("payload OpenSanctions non e' un oggetto")
            results = (((payload.get("responses") or {}).get("q1") or {}).get(
                "results", []
            ))
            if not isinstance(results, list):
                raise ValueError("payload OpenSanctions: results non e' una lista")
            candidates = []
            for item in results[:20]:
                if not isinstance(item, dict) or not item.get("match"):
                    continue
                props = item.get("properties") or {}
                if not isinstance(props, dict):
                    props = {}
                def values(*keys: str) -> list[str]:
                    out: list[str] = []
                    for prop in keys:
                        raw = props.get(prop) or []
                        if isinstance(raw, (str, bytes)):
                            raw = [raw]
                        if isinstance(raw, list):
                            out.extend(str(v) for v in raw if v)
                    return out
                identifier_values = []
                for prop in (
                    "registrationNumber", "taxNumber", "leiCode",
                    "idNumber", "passportNumber",
                ):
                    identifier_values.extend(
                        {"type": prop, "value": value}
                        for value in values(prop)
                    )
                candidates.append({
                    "id": item.get("id"),
                    "name": item.get("caption") or (values("name") or [None])[0],
                    "aliases": values("alias", "weakAlias", "previousName"),
                    "schema": item.get("schema"),
                    "type": item.get("schema"),
                    "score": item.get("score"),
                    "datasets": item.get("datasets") or [],
                    "topics": values("topics") or item.get("topics") or [],
                    "countries": values("country", "nationality", "jurisdiction"),
                    "date_of_birth": values("birthDate"),
                    "identifiers": identifier_values,
                    "source": "OpenSanctions",
                })
            assessed = assess_watchlist_matches(
                name, candidates, country=country, entity_type=entity_type,
                date_of_birth=date_of_birth, identifiers=identifiers,
            )
            return ok_result(source_id, assessed, raw=payload)
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(source_id, str(exc))

    def rdap_domain(
        self, domain: str, now: datetime | None = None
    ) -> SourceResult[dict[str, Any]]:
        source_id = "rdap"
        current = now or datetime.now(timezone.utc)
        response = get_response(
            self.http, f"https://rdap.org/domain/{domain}", headers=self._headers()
        )
        failure: SourceResult[Any] | None = http_failure(
            source_id, response, data={"domain": domain, "available": False}
        )
        if failure is not None:
            return failure
        try:
            payload = parse_json(response)
            if not isinstance(payload, dict):
                raise ValueError("payload RDAP non è un oggetto")
            events = {
                event.get("eventAction"): event.get("eventDate")
                for event in payload.get("events", [])
            }
            registered = events.get("registration")
            age = None
            if registered:
                try:
                    stamp = datetime.fromisoformat(
                        str(registered).replace("Z", "+00:00")
                    )
                    if stamp.tzinfo is None:
                        stamp = stamp.replace(tzinfo=timezone.utc)
                    age = (current - stamp).days
                except ValueError:
                    age = None
            registrar = None
            for entity in payload.get("entities", []):
                if "registrar" in entity.get("roles", []):
                    card = (entity.get("vcardArray") or [None, []])[1]
                    registrar = next(
                        (item[3] for item in card if item and item[0] == "fn"), None
                    )
            return ok_result(
                source_id,
                {
                    "domain": domain,
                    "available": True,
                    "registered": registered,
                    "age_days": age,
                    "expires": events.get("expiration"),
                    "changed": events.get("last changed"),
                    "registrar": registrar,
                    "nameservers": [
                        item.get("ldhName") for item in payload.get("nameservers", [])
                    ],
                },
                raw=payload,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            return error_result(
                source_id, str(exc), data={"domain": domain, "available": False}
            )

    def lookup(
        self,
        *,
        country: str | None = None,
        vat: str | None = None,
        name: str | None = None,
    ) -> dict[str, SourceResult[Any]]:
        results: dict[str, SourceResult[Any]] = {}
        cc = normalize_country(country) or country_from_vat(vat)
        if vat and cc in EU_VIES:
            number = re.sub(r"[\s.-]", "", vat.upper())
            if number[:2].isalpha():
                number = number[2:]
            results["vies"] = self.vies(cc, number)
        if vat and cc == "BR":
            results["brasilapi_cnpj"] = self.cnpj(vat)
        if name:
            results["gleif"] = self.gleif(name)
        return results


RegistryAdapter = RegistrySources
vies_check = RegistrySources.vies
cnpj_lookup = RegistrySources.cnpj
gleif_search = RegistrySources.gleif
