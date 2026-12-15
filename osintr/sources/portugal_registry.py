"""Registro societario portoghese via aggregatore pubblico (senza chiave).

Fonte verificata live il 2026-12-12: la scheda gratuita eInforma
(Informa D&B) per NIF risponde senza chiave e senza pagamento con
denominazione, sede, CAE, anzianita' e ultime modifiche registrate.

Limiti onesti: NON e' la certidao permanente ufficiale del Registo
Comercial e la scheda gratuita NON mostra gerente, capitale sociale
ne' oggetto sociale (sono nel rapporto a pagamento; gli aggregatori
che li mostrano gratis, firmum.eu e rigorbiz.pt, dal VM di lavoro
rispondono con challenge Cloudflare / 403, verificato live). Per
gerente/capitale/oggetto il modulo restituisce i link di
consultazione manuale e lo dichiara: mai fingere copertura.
"""

from __future__ import annotations
from osintr.analysis.html_text import html_to_text

import html
import re
from dataclasses import dataclass, field
from typing import Any

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    get_response,
    http_failure,
    ok_result,
    response_text,
)

SOURCE_ID = "portugal_registry"
EINFORMA_URL = (
    "https://www.einforma.pt/servlet/app/portal/ENTP/prod/"
    "ETIQUETA_EMPRESA/nif/{nif}/source/fichaemp/campaign/emp_prox/"
)


@dataclass
class PortugalRegistryConfig:
    """Impostazioni del provider; nessuna chiave richiesta."""


def valid_pt_nif(value: str) -> bool:
    """Checksum NIF portoghese (9 cifre, pesi 9..2)."""
    digits = re.sub(r"\D", "", value or "")
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    total = sum(int(d) * (9 - i) for i, d in enumerate(digits[:8]))
    check = 11 - (total % 11)
    return (0 if check >= 10 else check) == int(digits[8])


def _plain_text(raw: str) -> str:
    text = html_to_text(raw)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def parse_einforma_page(raw: str, nif: str) -> dict[str, Any] | None:
    """Estrae i campi gratuiti dalla scheda eInforma (None se assente)."""
    text = _plain_text(raw)
    if "Morada:" not in text:
        return None
    name_match = re.search(r"Denominação:\s*(.+?)\s+Morada:", text)
    address_match = re.search(
        r"Morada:\s*(.+?)\s+C[óo]digo Postal:\s*(\d{4}-\d{3})\s+"
        r"([A-ZÀ-Þ][A-ZÀ-Þ ]*?)\s+Portugal",
        text,
    )
    cae_match = re.search(r"Atividade \(CAE\):\s*(\d{5})\s*-\s*(.+?)\s+Antiguidade", text)
    age_match = re.search(r"Antiguidade:\s*(\d+)\s*ano", text)
    changes = re.findall(
        r"(\d{4}-\d{2}-\d{2})\s*:\s*([A-ZÀ-Þ][^0-9]{2,60}?)"
        r"(?=\s+\d{4}-|\s+Empresas próximas|\s+Acesso|\s*$)",
        text,
    )
    name = name_match.group(1).strip(" -") if name_match else None
    if name:
        # La scheda ripete la denominazione due volte di seguito.
        half = len(name) // 2
        if len(name) % 2 == 1 and name[:half] == name[half + 1 :]:
            name = name[:half].strip()
    return {
        "nif": nif,
        "name": name,
        "address": address_match.group(1).strip() if address_match else None,
        "postal_code": address_match.group(2) if address_match else None,
        "city": (
            address_match.group(3).strip().title() if address_match else None
        ),
        "country": "PT",
        "cae": cae_match.group(1) if cae_match else None,
        "cae_description": cae_match.group(2).strip() if cae_match else None,
        "age_years": int(age_match.group(1)) if age_match else None,
        "recent_changes": [
            {"date": date, "change": change.strip()}
            for date, change in changes[:5]
        ],
        # Campi NON presenti nella scheda gratuita: dichiarati, mai
        # inventati. managers resta vuoto finche' una fonte gratuita
        # strutturata non li espone (vedi docstring del modulo).
        "managers": [],
        "capital": None,
        "corporate_object": None,
        "incorporation_date": None,
        "manual_lookup": {
            "einforma": EINFORMA_URL.format(nif=nif),
            "firmum": f"https://firmum.eu/empresa/{nif}",
            "certidao_permanente": (
                "https://registo.justica.gov.pt/Empresas/"
                "Consultar-Cartao-de-Empresa-ou-Pessoa-Coletiva/iniciar"
            ),
        },
        "_source": (
            "eInforma.pt (Informa D&B), scheda gratuita per NIF: "
            "aggregatore del registro commerciale, NON la certidao "
            "permanente ufficiale"
        ),
        "_note": (
            "Gerente, capitale sociale e oggetto sociale non sono "
            "nella scheda gratuita eInforma: consultazione manuale "
            "su firmum.eu o certidao permanente (a pagamento). "
            "L'anzianita' 0 anni indica costituzione nell'ultimo anno."
        ),
    }


@dataclass
class PortugalRegistrySource:
    """Lookup societa' portoghese per NIF dietro il port HTTP."""

    http: HttpClient
    config: PortugalRegistryConfig = field(
        default_factory=PortugalRegistryConfig
    )

    def by_nif(self, nif: str) -> SourceResult[dict[str, Any]]:
        digits = re.sub(r"\D", "", nif or "")
        if len(digits) != 9:
            return error_result(
                SOURCE_ID, "NIF portoghese non valido: servono 9 cifre"
            )
        if not valid_pt_nif(digits):
            return error_result(
                SOURCE_ID,
                "NIF portoghese con checksum non valido: "
                "controlla le 9 cifre",
            )
        response = get_response(
            self.http, EINFORMA_URL.format(nif=digits)
        )
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        parsed = parse_einforma_page(response_text(response), digits)
        if parsed is None:
            return ok_result(
                SOURCE_ID,
                {
                    "nif": digits,
                    "found": False,
                    "_source": "eInforma.pt (scheda gratuita per NIF)",
                    "_note": (
                        "Nessuna scheda eInforma per questo NIF: la "
                        "societa' puo' non essere nel loro database o "
                        "essere molto recente; non prova che non esista "
                        "nel Registo Comercial."
                    ),
                },
            )
        parsed["found"] = True
        return ok_result(SOURCE_ID, parsed)


def portugal_by_nif(
    nif: str, http: HttpClient
) -> SourceResult[dict[str, Any]]:
    """Funzione pulita: societa' portoghese per NIF."""
    return PortugalRegistrySource(http).by_nif(nif)


__all__ = [
    "PortugalRegistryConfig",
    "PortugalRegistrySource",
    "parse_einforma_page",
    "portugal_by_nif",
    "valid_pt_nif",
]
