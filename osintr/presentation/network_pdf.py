"""Rapporto di rete: unisce piu' target gia' scansionati (domini, email, telefoni, username, nomi, CNPJ, Partita IVA)
in un unico PDF investigativo autonomo, con motivazioni per ogni classificazione, spiegazione di ogni
identificativo condiviso, schede per i soggetti (persone fisiche) individuati nei dati gia' raccolti, e una
scheda di dettaglio reale per ciascun target (non un semplice rimando al JSON).

Gli identificativi condivisi (IP, wallet, email, telefono, CNPJ/PIVA, WHOIS, amministratori societari...)
arrivano gia' calcolati dal motore di correlazione di osint_recon.py (lo stesso usato da --correlate): questo
modulo non li ricalcola e non effettua nessuna nuova richiesta di rete - si limita a leggere i dati gia'
raccolti (nei dizionari `data` di ogni scansione) e a organizzarli in un rapporto leggibile.

Il modulo "soggetti" raggruppa solo i nominativi gia' emersi dalle fonti ufficiali consultate per i target di
questa indagine (WHOIS pubblico dei domini, amministratori da registri societari pubblici). Un target nome viene
cercato separatamente come frase esatta, ma una corrispondenza nominale resta soggetta a omonimie.

Per l'analisi di dettaglio di un singolo dominio generata dalla scansione singola (flusso dei fondi completo,
codice del sito riga per riga) resta osintr_ext.report; qui l'obiettivo e' la vista d'insieme multi-target.
"""

from __future__ import annotations

import math
import re
from datetime import date
from xml.sax.saxutils import escape  # nosec B406 - string escaping only, no XML parsing

from reportlab.graphics.shapes import Circle, Drawing, Line, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from .. import VERSION
from ..analysis.formatting import short
from ..domain.findings import Finding
from .findings_text import render_finding

NAVY = colors.HexColor("#1b2b44")
GREY = colors.HexColor("#555555")
LIGHT = colors.HexColor("#f4f6f8")
LEVEL_HEX = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#b45309",
    "low": "#15803d",
}
VERDICT_HEX = {
    "ALTO RISCHIO": "#b91c1c",
    "SOSPETTO": "#c2410c",
    "DA VERIFICARE": "#b45309",
    "PULITO": "#15803d",
}
# Colore del nodo della mappa quando manca il livello del caso forense:
# il verdetto del singolo target (DA VERIFICARE resta grigio).
VERDICT_LEVEL = {"ALTO RISCHIO": "high", "SOSPETTO": "medium", "PULITO": "low"}
TYPE_LABEL_IT = {
    "domain": "dominio",
    "email": "email",
    "phone": "telefono",
    "username": "username",
    "person": "persona/nome",
    "company_name": "societa'/marchio",
    "cnpj": "CNPJ",
    "piva": "Partita IVA",
    "nif_pt": "NIF portoghese",
    "iban": "IBAN",
    "wallet_tron": "wallet TRON",
    "wallet_blockchain": "wallet EVM",
}
TYPE_LABEL_EN = {
    "domain": "domain",
    "email": "email",
    "phone": "phone",
    "username": "username",
    "person": "person/name",
    "company_name": "company/brand",
    "cnpj": "CNPJ",
    "piva": "VAT number",
    "nif_pt": "Portuguese NIF",
    "iban": "IBAN",
    "wallet_tron": "TRON wallet",
    "wallet_blockchain": "EVM wallet",
}
STRENGTH_LABEL = {
    "it": {"strong": "FORTE", "weak": "DA VERIFICARE"},
    "en": {"strong": "STRONG", "weak": "TO VERIFY"},
}
PERSON_KINDS = {"Amministratore societario", "WHOIS owner/person"}

# Spiegazione del meccanismo di ciascun tipo di identificativo condiviso: a cosa corrisponde nei dati raccolti
# e perche' quel tipo e' considerato forte o da verificare. Puramente descrittivo del meccanismo, non specifico
# all'istanza (la fonte puntuale - WHOIS del dominio X, registro societario di Y - e' indicata nelle schede target).
CORR_EXPL = {
    "it": {
        "Amministratore societario": "Lo stesso nominativo compare come amministratore, presidente o direttore "
        "nei dati del registro societario (CNPJ) pubblico dei target indicati.",
        "WHOIS owner/person": "Lo stesso nominativo compare nel campo pubblico owner/person del WHOIS dei "
        "domini indicati.",
        "CNPJ": "Lo stesso numero di registrazione societaria (CNPJ) e' stato trovato nel contenuto pubblicato "
        "sui siti indicati.",
        "Partita IVA": "Lo stesso numero di partita IVA e' stato trovato nel contenuto pubblicato sui siti indicati.",
        "Email nel sito": "Lo stesso indirizzo email compare nel contenuto pubblico dei siti indicati.",
        "Email nel WHOIS": "Lo stesso indirizzo email compare nel campo pubblico del WHOIS dei domini indicati.",
        "Telefono nel sito": "Lo stesso numero di telefono compare nel contenuto pubblico dei siti indicati.",
        "Telefono": "Lo stesso numero di telefono collega i target indicati: puo' essere un target "
        "dell'indagine, un numero trovato nel contenuto di un sito o il numero registrato di una "
        "societa' nel registro pubblico.",
        "Nome persona": "Lo stesso nominativo compare nei dati raccolti per i target indicati: "
        "corrispondenza debole, possibile omonimia (un nome non e' un elemento infrastrutturale).",
        "Email target": "Lo stesso indirizzo email e' un target dell'indagine e compare anche nei dati raccolti per un altro target.",
        "Telefono target": "Lo stesso numero di telefono e' un target dell'indagine e compare anche nei dati raccolti per un altro target.",
        "Persona target": "Lo stesso nominativo e' un target dell'indagine e compare anche nei dati raccolti per un altro target: corrispondenza debole, possibile omonimia.",
        "IBAN target": "Lo stesso IBAN e' un target dell'indagine e compare anche nei dati raccolti per un altro target.",
        "Wallet TRON target": "Lo stesso wallet TRON e' un target dell'indagine e compare anche nei dati raccolti per un altro target.",
        "Wallet EVM target": "Lo stesso wallet EVM e' un target dell'indagine e compare anche nei dati raccolti per un altro target.",
        "IP": "I target indicati risolvono sullo stesso indirizzo IP: puo' indicare lo stesso gestore, ma anche "
        "un servizio di hosting/CDN condiviso da migliaia di siti non collegati.",
        "Reverse DNS hostname": "Lo stesso nome host inverso e' associato agli IP indicati: stesso indizio "
        "dell'IP condiviso, con lo stesso limite.",
        "SSL issuer org": "I certificati TLS indicati sono emessi dalla stessa organizzazione: spesso e' solo "
        "la Certification Authority (es. Let's Encrypt, Google Trust Services), usata da milioni di siti.",
        "default_strong": "Identificativo univoco trovato nei target indicati nei dati gia' raccolti.",
        "default_weak": "Elemento condiviso tra i target indicati.",
        "person_caveat": "Un nominativo identico non dimostra da solo che si tratti della stessa persona fisica: "
        "possibile omonimia, dato storico o WHOIS non aggiornato. Va incrociato con altre evidenze prima di "
        "attribuire un'identita'.",
    },
    "en": {
        "Amministratore societario": "The same name appears as administrator, president or director in the "
        "public company registry (CNPJ) data of the listed targets.",
        "WHOIS owner/person": "The same name appears in the public owner/person WHOIS field of the listed domains.",
        "CNPJ": "The same company registration number (CNPJ) was found in the published content of the listed sites.",
        "Partita IVA": "The same VAT number was found in the published content of the listed sites.",
        "Email nel sito": "The same email address appears in the public content of the listed sites.",
        "Email nel WHOIS": "The same email address appears in the public WHOIS field of the listed domains.",
        "Telefono nel sito": "The same phone number appears in the public content of the listed sites.",
        "Telefono": "The same phone number links the listed targets: it may be a target of the "
        "investigation, a number found in a site's content, or a company's registered number in "
        "the public registry.",
        "Nome persona": "The same name appears in the data collected for the listed targets: weak "
        "match, possible homonymy (a name is not an infrastructure element).",
        "Email target": "The same email address is a target of the investigation and also appears in the data collected for another target.",
        "Telefono target": "The same phone number is a target of the investigation and also appears in the data collected for another target.",
        "Persona target": "The same name is a target of the investigation and also appears in the data collected for another target: weak match, possible homonymy.",
        "IBAN target": "The same IBAN is a target of the investigation and also appears in the data collected for another target.",
        "Wallet TRON target": "The same TRON wallet is a target of the investigation and also appears in the data collected for another target.",
        "Wallet EVM target": "The same EVM wallet is a target of the investigation and also appears in the data collected for another target.",
        "IP": "The listed targets resolve to the same IP address: may indicate the same operator, but could also be "
        "shared hosting/CDN infrastructure used by thousands of unrelated sites.",
        "Reverse DNS hostname": "The same reverse DNS hostname is associated with the listed IPs: same clue as the "
        "shared IP, with the same limitation.",
        "SSL issuer org": "The listed TLS certificates are issued by the same organisation: often just the "
        "Certification Authority (e.g. Let's Encrypt, Google Trust Services), used by millions of sites.",
        "default_strong": "Unique identifier found in the listed targets in the data already collected.",
        "default_weak": "Shared element between the listed targets.",
        "person_caveat": "An identical name does not by itself prove the same physical person: possible "
        "homonymy, stale data or an outdated WHOIS record. Cross-check with other evidence before "
        "attributing an identity.",
    },
}

S = {
    "it": {
        "title": "RAPPORTO DI RETE - INDAGINE MULTI-TARGET",
        "subtitle": "Confronto tra {n} target, identificativi condivisi e soggetti individuati",
        "version": "Versione 1.0 | {d} | Analista: {a}{c}",
        "s1": "1. Sintesi",
        "s2": "2. Target e classificazione",
        "s3": "3. Soggetti individuati",
        "s4": "4. Identificativi condivisi",
        "s5": "5. Mappa della rete",
        "s6": "6. Schede di dettaglio per target",
        "toc": "Indice",
        "cover_note": "Rapporto investigativo basato esclusivamente sui dati gia' raccolti dalle scansioni "
        "individuali dei target elencati; nessuna nuova richiesta di rete e' stata effettuata per generarlo.",
        "cover_meta_targets": "Target analizzati",
        "cover_meta_tool": "Strumento",
        "map_intro": "Ogni nodo e' un target; un arco collega due target che condividono un identificativo "
        "o di cui uno e' stato scoperto dai dati dell'altro nella cascata pivot (provenienza). "
        "I nodi senza archi non condividono identificativi ne' provenienza con gli altri target.",
        "map_legend_strong": "Arco arancione continuo: identificativo FORTE (univoco, es. telefono, CNPJ).",
        "map_legend_weak": "Arco grigio tratteggiato: identificativo DA VERIFICARE (corrispondenza debole, es. nome persona).",
        "map_legend_provenance": "Arco blu puntinato: provenienza nella cascata pivot (target scoperto dai dati "
        "dell'altro; direzione, fonte e motivo nella lista sotto la mappa). Non e' una correlazione "
        "ne' prova di collegamento.",
        "map_legend_nodes": "Colore del nodo: livello di rischio del target (arancione HIGH, ambra MEDIUM, verde LOW, grigio da verificare/non classificato).",
        "map_provenance_title": "Provenienza nella cascata (da -> a):",
        "map_none": "Nessun identificativo condiviso ne' provenienza nota: la mappa mostra {n} nodi isolati.",
        "summary_targets": "Target analizzati: {n} ({types})",
        "summary_shared": "Identificativi condivisi individuati: {n} ({strong_txt}, {weak} da verificare)",
        "summary_subjects": "Soggetti (persone fisiche) individuati nei dati raccolti: {n}",
        "summary_note": "Questo rapporto riunisce i dati gia' raccolti dalle scansioni individuali dei target "
        "elencati sotto; nessuna nuova richiesta e' stata effettuata per generarlo.",
        "targets_cols": ["Target", "Tipo", "Rischio / esito della ricerca"],
        "src_title": "Fonti consultate",
        "src_cols": ["Fonte", "Esito", "Dettaglio"],
        "out_found": "dati trovati",
        "out_not_found": "interrogata, nessun risultato",
        "out_error": "ERRORE (non e' un esito negativo)",
        "out_skipped": "non eseguita",
        "raw_only": "Le fonti segnate 'dati trovati' hanno restituito dati che non rientrano in questa scheda di sintesi: sono nel JSON completo indicato in fondo.",
        "nothing_found": "Nessun dato utile trovato nelle fonti consultate (vedi tabella).",
        "why_label": "Perche':",
        "shared_title_note": "Il livello FORTE o DA VERIFICARE indica l'affidabilita' tecnica dell'identificativo "
        "(quanto e' improbabile una coincidenza), non il livello di rischio del target. Sono due "
        "valutazioni distinte.",
        "shared_cols": ["Identificativo", "Valore", "Affidabilita'", "Condiviso da"],
        "none_shared": "Nessun identificativo condiviso individuato tra i target analizzati con i dati raccolti.",
        "subjects_none": "Nessun nominativo di persona fisica e' emerso dai dati pubblici (WHOIS, registri "
        "societari) raccolti per questi target.",
        "spelling_note": "Attenzione all'ortografia: il target {target} risulta scritto {registry} nel registro "
        "pubblico. I due nominativi sono trattati come lo stesso soggetto in base alla somiglianza, ma la "
        "discrepanza va verificata prima di attribuire l'identita'.",
        "partial_data": "Dati parziali: ",
        "subjects_role": "Ruolo/fonte",
        "subjects_targets": "Target collegati",
        "detail_note": "Scheda con i dati effettivamente raccolti per ciascun target (non un rimando al file: i "
        "JSON restano disponibili come dato grezzo completo, citati come fonte in fondo a ogni scheda).",
        "d_company": "Società",
        "d_admins": "Soci / amministratori",
        "d_ai": "Sintesi AI",
        "d_whois": "WHOIS (sintesi)",
        "d_ip": "Rete",
        "d_subdomains": "Sottodomini (CT log)",
        "d_emails": "Email trovate",
        "d_phones": "Telefoni trovati",
        "d_crypto": "Indirizzi crypto trovati",
        "d_findings": "Indicatori rilevati",
        "d_verdict": "Verdetto",
        "d_source": "Dati grezzi completi (JSON)",
        "na": "n/d",
        "none_found": "nessuno",
                "unreachable": "NON VERIFICATO - sito irraggiungibile durante la scansione ({reason}): riprovare, "
        "non e' un giudizio di basso rischio",
        "footer_line1": "Rapporto di rete generato da osintr {v} - {d}",
        "footer_line2": "Identificativi e soggetti emersi dai dati pubblici raccolti, non prova di collegamento "
        "legale ne' attribuzione di identita' certa.",
    },
    "en": {
        "title": "NETWORK REPORT - MULTI-TARGET INVESTIGATION",
        "subtitle": "Comparison of {n} targets, shared identifiers and identified subjects",
        "version": "Version 1.0 | {d} | Analyst: {a}{c}",
        "s1": "1. Summary",
        "s2": "2. Targets and classification",
        "s3": "3. Identified subjects",
        "s4": "4. Shared identifiers",
        "s5": "5. Network map",
        "s6": "6. Per-target detail sheets",
        "toc": "Contents",
        "cover_note": "Investigative report based solely on data already collected from the individual scans "
        "of the listed targets; no new network request was made to produce it.",
        "cover_meta_targets": "Targets analysed",
        "cover_meta_tool": "Tool",
        "map_intro": "Each node is a target; an edge links two targets sharing an identifier, or one "
        "discovered from the other's data in the pivot cascade (provenance). Nodes without edges "
        "share no identifier or provenance with the other targets.",
        "map_legend_strong": "Solid orange edge: STRONG identifier (unique, e.g. phone, CNPJ).",
        "map_legend_weak": "Dashed grey edge: TO VERIFY identifier (weak match, e.g. person name).",
        "map_legend_provenance": "Dotted blue edge: provenance in the pivot cascade (target discovered from "
        "the other's data; direction, source and reason in the list below the map). It is not a "
        "correlation nor proof of a link.",
        "map_legend_nodes": "Node colour: target risk level (orange HIGH, amber MEDIUM, green LOW, grey to verify/unclassified).",
        "map_provenance_title": "Cascade provenance (from -> to):",
        "map_none": "No shared identifier or known provenance: the map shows {n} isolated nodes.",
        "summary_targets": "Targets analysed: {n} ({types})",
        "summary_shared": "Shared identifiers found: {n} ({strong_txt}, {weak} to verify)",
        "summary_subjects": "Natural persons identified in the collected data: {n}",
        "summary_note": "This report compiles data already collected from the individual scans of the targets "
        "listed below; no new request was made to produce it.",
        "targets_cols": ["Target", "Type", "Risk / search outcome"],
        "src_title": "Sources consulted",
        "src_cols": ["Source", "Outcome", "Detail"],
        "out_found": "data found",
        "out_not_found": "queried, no result",
        "out_error": "ERROR (not a negative result)",
        "out_skipped": "not run",
        "raw_only": "Sources marked 'data found' returned data not shown in this summary card: see the full JSON listed below.",
        "nothing_found": "No useful data found in the consulted sources (see table).",
        "why_label": "Why:",
        "shared_title_note": "STRONG or TO VERIFY reflects the technical reliability of the identifier (how "
        "unlikely a coincidence is), not the target's risk level. These are two separate assessments.",
        "shared_cols": ["Identifier", "Value", "Reliability", "Shared by"],
        "none_shared": "No shared identifier was found across the analysed targets with the data collected.",
        "subjects_none": "No natural-person name emerged from the public data (WHOIS, company registries) "
        "collected for these targets.",
        "spelling_note": "Spelling warning: the target {target} is spelled {registry} in the public registry. "
        "The two names are treated as the same subject based on similarity, but the discrepancy must be "
        "verified before attributing the identity.",
        "partial_data": "Partial data: ",
        "subjects_role": "Role/source",
        "subjects_targets": "Linked targets",
        "detail_note": "Sheet with the data actually collected for each target (not a pointer: the JSON files "
        "remain available as the full raw data, cited as the source at the bottom of each sheet).",
        "d_company": "Company",
        "d_admins": "Partners / officers",
        "d_ai": "AI summary",
        "d_whois": "WHOIS (summary)",
        "d_ip": "Network",
        "d_subdomains": "Subdomains (CT log)",
        "d_emails": "Emails found",
        "d_phones": "Phone numbers found",
        "d_crypto": "Crypto addresses found",
        "d_findings": "Indicators found",
        "d_verdict": "Verdict",
        "d_source": "Full raw data (JSON)",
        "na": "n/a",
        "none_found": "none",
        "unreachable": "NOT VERIFIED - site unreachable during the scan ({reason}): retry, this is not a "
        "low-risk assessment",
        "footer_line1": "Network report generated by osintr {v} - {d}",
        "footer_line2": "Identifiers and subjects from publicly collected data, not proof of a legal link "
        "nor a confirmed identity attribution.",
    },
}


# The network case itself is built by ``use_cases.scan_network.build_network_case``;
# this module only renders it.


# Errori dei provider riportati in italiano chiaro, non nel testo grezzo inglese.
_PROVIDER_ERROR_TRANSLATIONS = (
    (
        "Censys Legacy Search was decommissioned on September 30, 2026.",
        "Il servizio Censys Legacy Search e' stato dismesso il 30 settembre 2026.",
    ),
    ("credits_insufficient", "crediti esauriti"),
    ("quota exceeded", "quota esaurita"),
    ("rate limit", "limite di richieste raggiunto"),
    ("unauthorized", "non autorizzato"),
)


def _translate_provider_error(detail: str, lang: str) -> str:
    """Traduce gli errori noti dei provider; il resto resta com'e' (it)."""

    if lang == "en" or not detail:
        return detail
    text = detail
    for raw, translated in _PROVIDER_ERROR_TRANSLATIONS:
        text = text.replace(raw, translated)
    return text


def _clean_detail(detail: str) -> str:
    """Toglie i codici interni (es. "T19") rimasti nei testi dei finding."""

    text = re.sub(r"\s+da\s+T\d{2}\b", "", str(detail))
    text = re.sub(r"\bT\d{2}\b", "", text)
    return re.sub(r"\s+", " ", text).strip()


def _fit_width(text: str, font_name: str, font_size: float, max_width: float) -> str:
    """Tronca con ellissi se il testo non entra nella larghezza data."""

    if stringWidth(text, font_name, font_size) <= max_width:
        return text
    while text and stringWidth(text + "...", font_name, font_size) > max_width:
        text = text[:-1]
    return text + "..."


def _source_detail_text(row: dict, T: dict, lang: str) -> str:
    """Dettaglio fonte: errori dei provider in italiano, codici interni tolti.

    Una riga "dati trovati" con dettaglio non vuoto significa che la fonte
    ha restituito dati solo in parte (alcuni provider in errore): lo dice
    esplicitamente invece di mostrare il testo grezzo dell'errore.
    """

    detail = _clean_detail(_translate_provider_error(str(row.get("detail") or ""), lang))
    if row.get("outcome") == "found" and detail:
        detail = T["partial_data"] + detail
    return detail[:300]


def _reason_text(t: dict, idx: int, title: str, detail: str, lang: str) -> tuple[str, str]:
    """Titolo/dettaglio: se mancano, li ricava dal codice del finding (testi IT/EN)."""
    if not (title or detail):
        refs = t.get("reason_findings") or []
        if idx < len(refs):
            try:
                title, detail = render_finding(Finding.from_dict(refs[idx]), lang)
            except (KeyError, TypeError, ValueError):
                pass
    # Il finding "nessun soggetto giuridico dichiarato" si riferisce al
    # contenuto visibile del sito: la societa' indicata nella scheda proviene
    # dal registro pubblico, non dal sito. Spiegarlo evita la contraddizione
    # apparente tra finding e scheda.
    refs = t.get("reason_findings") or []
    if idx < len(refs):
        code = str(refs[idx].get("code") or "")
        if (
            code == "ENT_NO_ENTITY"
            and (t.get("overview") or {}).get("company")
            and "registro pubblico" not in detail
            and "public registry" not in detail
        ):
            if lang == "en":
                detail += (
                    " This refers to the site's visible content: the company shown "
                    "in the card comes from the public registry, not from the site."
                )
            else:
                detail += (
                    " Il riferimento e' al contenuto visibile del sito: la societa' "
                    "indicata nella scheda proviene dal registro pubblico, non dal sito."
                )
    return title, detail


class _NetworkDocTemplate(SimpleDocTemplate):
    """SimpleDocTemplate che alimenta l'indice con le sezioni (stile h1).

    Solo le intestazioni di sezione usano lo stile ``h1``: titoli di copertina,
    indice, schede target e soggetti usano altri stili e non finiscono
    nell'indice. Richiede ``multiBuild`` per i numeri di pagina.
    """

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == "h1":
            self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))


_NODE_FILL = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#b45309"),
    "low": colors.HexColor("#15803d"),
}


# Provenienza cascata: blu puntinato, distinto dalle correlazioni
# (arancione continuo FORTE, grigio tratteggiato DA VERIFICARE).
PROVENANCE_COLOR = colors.HexColor("#2563eb")


def _provenance_pairs(provenance_edges: list[dict] | None) -> list[tuple[str, str]]:
    """Coppie (da, a) dagli archi di provenienza, entrambe le forme."""

    pairs = []
    for edge in provenance_edges or []:
        if not isinstance(edge, dict):
            continue
        source = str(edge.get("from") or edge.get("from_target") or "")
        target = str(edge.get("to") or edge.get("value") or "")
        if source and target and source != target:
            pairs.append((source, target))
    return pairs


def _network_map(
    targets: list[dict],
    shared: list[dict],
    provenance_edges: list[dict] | None = None,
) -> Drawing:
    """Mappa della rete disegnata con ReportLab (niente librerie esterne).

    Nodi su cerchio (leggibile fino a ~20 target), archi = identificativi
    condivisi (arancione continuo = FORTE, grigio tratteggiato = DA
    VERIFICARE) piu' archi di provenienza cascata (blu puntinato:
    target scoperto dai dati dell'altro, non una correlazione).
    Le etichette sono troncate con ellissi, mai spezzate.
    """

    width, height = 178 * mm, 150 * mm
    drawing = Drawing(width, height)
    count = len(targets)
    if not count:
        return drawing
    cx, cy = width / 2, height / 2
    # Raggio nodi + due anelli di etichette alternati: con 17 nodi le
    # etichette adiacenti si sovrapporrebbero sullo stesso anello.
    radius = min(width, height) / 2 - 24 * mm
    positions: dict[str, tuple[float, float]] = {}
    for index, target in enumerate(targets):
        angle = 2 * math.pi * index / count - math.pi / 2
        x = cx + radius * math.cos(angle)
        y = cy + radius * math.sin(angle)
        positions[target["target"]] = (x, y)
    for item in shared:
        members = [t for t in item.get("targets", []) if t in positions]
        strong = item.get("strength") == "strong"
        for first in range(len(members)):
            for second in range(first + 1, len(members)):
                x1, y1 = positions[members[first]]
                x2, y2 = positions[members[second]]
                line = Line(
                    x1,
                    y1,
                    x2,
                    y2,
                    strokeColor=colors.HexColor("#c2410c")
                    if strong
                    else colors.HexColor("#888888"),
                    strokeWidth=1.2 if strong else 0.7,
                )
                if not strong:
                    line.strokeDashArray = [3, 3]
                drawing.add(line)
    # Provenienza sopra le correlazioni: i puntini blu restano visibili
    # anche dove esiste gia' un arco di correlazione tra gli stessi nodi.
    for source, target in _provenance_pairs(provenance_edges):
        if source not in positions or target not in positions:
            continue
        x1, y1 = positions[source]
        x2, y2 = positions[target]
        line = Line(
            x1,
            y1,
            x2,
            y2,
            strokeColor=PROVENANCE_COLOR,
            strokeWidth=1.1,
        )
        line.strokeDashArray = [0.6, 2.4]
        line.strokeLineCap = 1  # round: puntini, non trattini
        drawing.add(line)
    for index, target in enumerate(targets):
        x, y = positions[target["target"]]
        angle = 2 * math.pi * index / count - math.pi / 2
        # Livello del caso forense, altrimenti verdetto del singolo target.
        node_level = str(target.get("level") or "")
        if not node_level:
            verdict_label = str(((target.get("verdict") or {}).get("verdict")) or "")
            node_level = VERDICT_LEVEL.get(verdict_label, "")
        fill = _NODE_FILL.get(node_level, colors.HexColor("#9ca3af"))
        drawing.add(Circle(x, y, 4.5, fillColor=fill, strokeColor=NAVY, strokeWidth=0.6))
        label = short(target["target"], 14, 8) if len(target["target"]) > 16 else target["target"]
        label_radius = radius + (11 * mm if index % 2 == 0 else 20 * mm)
        lx = cx + label_radius * math.cos(angle)
        ly = cy + label_radius * math.sin(angle)
        anchor = "middle"
        if math.cos(angle) > 0.5:
            anchor = "start"
            lx -= 4
        elif math.cos(angle) < -0.5:
            anchor = "end"
            lx += 4
        drawing.add(
            String(lx, ly - 2, label, fontName="Helvetica", fontSize=6.5, textAnchor=anchor)
        )
    return drawing


def render_network_report(network_case: dict, path: str, lang: str = "it") -> str:
    T = S.get(lang, S["it"])
    strength_label = STRENGTH_LABEL.get(lang, STRENGTH_LABEL["it"])
    expl = CORR_EXPL.get(lang, CORR_EXPL["it"])
    targets = network_case["targets"]
    shared = network_case["shared"]
    subjects = network_case.get("subjects", [])
    analyst = network_case["meta"].get("analyst") or ""
    case_ref = network_case["meta"].get("case_ref") or ""
    case_txt = (
        f" | Pratica: {case_ref}" if lang != "en" and case_ref else ""
    ) or (f" | Case ref: {case_ref}" if case_ref else "")
    today = date.today().isoformat()

    styles = {
        "h1": ParagraphStyle(
            "h1",
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=15.5,
            textColor=NAVY,
            spaceBefore=14,
            spaceAfter=6,
            keepWithNext=1,
        ),
        "h2": ParagraphStyle(
            "h2",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=12.5,
            textColor=NAVY,
            spaceBefore=8,
            spaceAfter=3,
            keepWithNext=0,
        ),
        "h2keep": ParagraphStyle(
            "h2keep",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=12.5,
            textColor=NAVY,
            spaceBefore=8,
            spaceAfter=3,
            keepWithNext=1,
        ),
        "body": ParagraphStyle(
            "body",
            fontName="Helvetica",
            fontSize=9,
            leading=12.5,
            textColor=colors.black,
        ),
        "small": ParagraphStyle(
            "small",
            fontName="Helvetica-Oblique",
            fontSize=7.5,
            leading=10,
            textColor=GREY,
        ),
        "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8, leading=10.5),
        "cellsm": ParagraphStyle(
            "cellsm", fontName="Helvetica", fontSize=7.5, leading=10
        ),
        "cellb": ParagraphStyle(
            "cellb", fontName="Helvetica-Bold", fontSize=8, leading=10.5
        ),
        "mono": ParagraphStyle("mono", fontName="Courier", fontSize=7.3, leading=9.5),
        "bullet": ParagraphStyle(
            "bullet",
            fontName="Helvetica",
            fontSize=8.3,
            leading=11.5,
            leftIndent=10,
            spaceAfter=2,
        ),
        "h1plain": ParagraphStyle(
            "h1plain",
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=15.5,
            textColor=NAVY,
            spaceBefore=14,
            spaceAfter=6,
            keepWithNext=1,
        ),
        "toc1": ParagraphStyle(
            "toc1",
            fontName="Helvetica",
            fontSize=10,
            leading=16,
            leftIndent=6,
            textColor=colors.black,
        ),
        "covermeta": ParagraphStyle(
            "covermeta",
            fontName="Helvetica",
            fontSize=10,
            leading=15,
            textColor=colors.black,
        ),
    }

    def P(text, style="body"):
        return Paragraph(escape(str(text)), styles[style])

    def table(rows, widths):
        t = Table(rows, colWidths=widths, repeatRows=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        return t

    story = []
    # ---- Copertina
    story.append(Spacer(1, 30 * mm))
    story.append(
        Paragraph(
            T["title"],
            ParagraphStyle(
                "title",
                fontName="Helvetica-Bold",
                fontSize=18,
                leading=22,
                textColor=NAVY,
                spaceAfter=6,
            ),
        )
    )
    story.append(
        Paragraph(
            T["subtitle"].format(n=len(targets)),
            ParagraphStyle(
                "coversub",
                fontName="Helvetica",
                fontSize=11,
                leading=14,
                textColor=GREY,
                spaceAfter=10,
            ),
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.2, color=NAVY))
    story.append(Spacer(1, 8))
    cover_rows = [
        [
            Paragraph(
                f"<b>{escape('Pratica' if lang == 'it' else 'Case ref')}</b>",
                styles["covermeta"],
            ),
            Paragraph(escape(case_ref or T["na"]), styles["covermeta"]),
        ],
        [
            Paragraph(
                f"<b>{escape('Analista' if lang == 'it' else 'Analyst')}</b>",
                styles["covermeta"],
            ),
            Paragraph(escape(analyst or T["na"]), styles["covermeta"]),
        ],
        [
            Paragraph(
                f"<b>{escape('Data' if lang == 'it' else 'Date')}</b>",
                styles["covermeta"],
            ),
            Paragraph(escape(today), styles["covermeta"]),
        ],
        [
            Paragraph(
                f"<b>{escape('Versione' if lang == 'it' else 'Version')}</b>",
                styles["covermeta"],
            ),
            Paragraph(escape("1.0"), styles["covermeta"]),
        ],
        [
            Paragraph(f"<b>{escape(T['cover_meta_targets'])}</b>", styles["covermeta"]),
            Paragraph(escape(str(len(targets))), styles["covermeta"]),
        ],
        [
            Paragraph(f"<b>{escape(T['cover_meta_tool'])}</b>", styles["covermeta"]),
            Paragraph(escape(f"osintr {VERSION}"), styles["covermeta"]),
        ],
    ]
    cover_table = Table(cover_rows, colWidths=[40 * mm, 138 * mm])
    cover_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.HexColor("#dddddd")),
            ]
        )
    )
    story.append(cover_table)
    story.append(Spacer(1, 10))
    story.append(P(T["cover_note"], "small"))
    story.append(Spacer(1, 4))
    story.append(
        P(T["version"].format(d=today, a=analyst or T["na"], c=case_txt), "small")
    )
    story.append(PageBreak())

    # ---- Indice (numeri di pagina via multiBuild)
    story.append(Paragraph(T["toc"], styles["h1plain"]))
    toc = TableOfContents()
    toc.levelStyles = [styles["toc1"]]
    story.append(toc)
    story.append(PageBreak())

    # ---- 1. Sintesi
    story.append(Paragraph(T["s1"], styles["h1"]))
    type_counts: dict[str, int] = {}
    for t in targets:
        type_counts[t["type_label"]] = type_counts.get(t["type_label"], 0) + 1
    types_txt = ", ".join(f"{v} {k}" for k, v in type_counts.items())
    strong_n = sum(1 for s in shared if s["strength"] == "strong")
    if lang == "it":
        strong_txt = "1 forte" if strong_n == 1 else f"{strong_n} forti"
    else:
        strong_txt = f"{strong_n} strong"
    story.append(P(T["summary_targets"].format(n=len(targets), types=types_txt)))
    story.append(
        P(
            T["summary_shared"].format(
                n=len(shared), strong_txt=strong_txt, weak=len(shared) - strong_n
            )
        )
    )
    story.append(P(T["summary_subjects"].format(n=len(subjects))))
    story.append(Spacer(1, 2))
    story.append(P(T["summary_note"], "small"))

    # ---- 2. Target e classificazione, con motivazione
    story.append(Paragraph(T["s2"], styles["h1"]))
    rows = [[P(c, "cellb") for c in T["targets_cols"]]]
    for t in targets:
        verdict = t.get("verdict") or {}
        if isinstance(verdict, dict) and verdict.get("verdict"):
            vlabel = str(verdict["verdict"])
            vcolor = VERDICT_HEX.get(vlabel, "#555555")
            lvl_txt = (
                f'<font color="{vcolor}"><b>{vlabel}</b></font>'
                f" (score {verdict.get('score', '?')})"
            )
            lvl_cell = Paragraph(lvl_txt, styles["cell"])
        elif t["level"]:
            lvl_txt = f'<font color="{LEVEL_HEX.get(t["level"], "#555555")}"><b>{t["level"].upper()}</b></font>'
            lvl_cell = Paragraph(lvl_txt, styles["cell"])
        else:
            lvl_cell = P(t.get("outcome_summary") or T["na"], "cell")
        # Identificativi lunghi (wallet, IBAN) troncati con ellissi, mai
        # spezzati a meta' parola: il valore intero resta nella scheda.
        display = (
            short(t["target"], 16, 10) if len(t["target"]) > 28 else t["target"]
        )
        rows.append([P(display, "cell"), P(t["type_label"], "cell"), lvl_cell])
    story.append(table(rows, [58 * mm, 28 * mm, 92 * mm]))
    story.append(Spacer(1, 4))
    for t in targets:
        if not t["reasons"] and not t["note"]:
            continue
        story.append(
            Paragraph(
                f"<b>{escape(t['target'])}</b>"
                + (f" - {escape(t['note'])}" if t["note"] else ""),
                styles["h2"],
            )
        )
        if t["reasons"]:
            for idx, (sev, title, detail, basis) in enumerate(t["reasons"]):
                title, detail = _reason_text(t, idx, title, detail, lang)
                detail = _clean_detail(detail)
                txt = f"<b>[{sev.upper()}] {escape(title)}</b> - {escape(detail)}"
                if basis:
                    txt += f" <i>(fonte: {escape(basis)})</i>"
                story.append(Paragraph("&bull; " + txt, styles["bullet"]))

    # ---- 3. Soggetti individuati
    story.append(Paragraph(T["s3"], styles["h1"]))
    story.append(P(expl["person_caveat"], "small"))
    story.append(Spacer(1, 3))
    if subjects:
        for s in subjects:
            story.append(Paragraph(escape(s["name"]), styles["h2"]))
            for r in s["roles"]:
                lbl = strength_label.get(r["strength"], r["strength"])
                story.append(
                    Paragraph(
                        f"&bull; <b>{escape(r['kind'])}</b> ({lbl}) - {escape(', '.join(r['targets']))}",
                        styles["bullet"],
                    )
                )
    else:
        story.append(P(T["subjects_none"]))
    for note in network_case.get("spelling_notes") or []:
        story.append(Spacer(1, 3))
        story.append(
            P(
                T["spelling_note"].format(
                    target=note.get("target", ""),
                    registry=note.get("registry", ""),
                )
            )
        )

    # ---- 4. Identificativi condivisi, con spiegazione
    story.append(Paragraph(T["s4"], styles["h1"]))
    story.append(P(T["shared_title_note"], "small"))
    story.append(Spacer(1, 3))
    if shared:
        rows = [[P(c, "cellb") for c in T["shared_cols"]]]
        for sh in sorted(
            shared, key=lambda x: (x["strength"] != "strong", x["kind"], x["value"])
        ):
            val = short(sh["value"]) if "wallet" in sh["kind"].lower() else sh["value"]
            rows.append(
                [
                    P(sh["kind"], "cell"),
                    P(val, "mono"),
                    P(strength_label.get(sh["strength"], sh["strength"]), "cell"),
                    P(", ".join(sh["targets"]), "cell"),
                ]
            )
        story.append(table(rows, [34 * mm, 48 * mm, 26 * mm, 62 * mm]))
        story.append(Spacer(1, 4))
        for sh in sorted(
            shared, key=lambda x: (x["strength"] != "strong", x["kind"], x["value"])
        ):
            why = expl.get(
                sh["kind"],
                expl[
                    "default_strong" if sh["strength"] == "strong" else "default_weak"
                ],
            )
            cav = (" " + expl["person_caveat"]) if sh["kind"] in PERSON_KINDS else ""
            story.append(
                Paragraph(
                    f"&bull; <b>{escape(sh['kind'])} = {escape(sh['value'])}:</b> {escape(why)}{escape(cav)}",
                    styles["bullet"],
                )
            )
    else:
        story.append(P(T["none_shared"]))

    # ---- 5. Mappa della rete (pagina nuova: disegno + legenda)
    provenance = [
        edge
        for edge in (network_case.get("provenance_edges") or [])
        if isinstance(edge, dict)
        and (edge.get("from") or edge.get("from_target"))
        and (edge.get("to") or edge.get("value"))
    ]
    story.append(PageBreak())
    story.append(Paragraph(T["s5"], styles["h1"]))
    story.append(P(T["map_intro"]))
    story.append(Spacer(1, 4))
    if shared or provenance:
        story.append(_network_map(targets, shared, provenance))
    else:
        story.append(P(T["map_none"].format(n=len(targets))))
    story.append(Spacer(1, 4))
    legends = [T["map_legend_strong"], T["map_legend_weak"]]
    if provenance:
        legends.append(T["map_legend_provenance"])
    legends.append(T["map_legend_nodes"])
    for legend in legends:
        story.append(Paragraph("&bull; " + escape(legend), styles["bullet"]))
    if provenance:
        # Lista testuale sotto la mappa: direzione, fonte e motivo di
        # ogni arco blu (la mappa da sola non mostra la direzione).
        story.append(Spacer(1, 4))
        story.append(Paragraph(T["map_provenance_title"], styles["h2keep"]))
        for edge in provenance:
            source_node = str(edge.get("from") or edge.get("from_target"))
            target_node = str(edge.get("to") or edge.get("value"))
            detail = "; ".join(
                part
                for part in (
                    (
                        f"{'fonte' if lang == 'it' else 'source'}: {edge['source']}"
                        if edge.get("source")
                        else ""
                    ),
                    (
                        f"{'motivo' if lang == 'it' else 'reason'}: {edge['reason']}"
                        if edge.get("reason")
                        else ""
                    ),
                )
                if part
            )
            txt = f"<b>{escape(source_node)} -&gt; {escape(target_node)}</b>"
            if detail:
                txt += f" ({escape(detail)})"
            story.append(Paragraph("&bull; " + txt, styles["bullet"]))

    # ---- 6. Schede di dettaglio per target (contenuto reale, non un percorso)
    story.append(PageBreak())
    story.append(Paragraph(T["s6"], styles["h1"]))
    story.append(P(T["detail_note"], "small"))
    for t in targets:
        ov = t["overview"]
        story.append(Spacer(1, 6))
        story.append(
            HRFlowable(width="100%", thickness=0.6, color=colors.HexColor("#cccccc"))
        )
        story.append(
            Paragraph(
                escape(t["target"])
                + f'  <font color="#555555">({escape(t["type_label"])})</font>',
                styles["h2"],
            )
        )
        d_rows = []
        ai_prov = t.get("ai_provenance") or {}
        if ai_prov.get("provider"):
            d_rows.append(
                (
                    T["d_ai"],
                    str(ai_prov["provider"])
                    + (f" ({ai_prov['model']})" if ai_prov.get("model") else ""),
                )
            )
        if t.get("ai_insights_text"):
            d_rows.append((T["d_ai"], str(t["ai_insights_text"])[:2000]))
        if ov["company"]:
            d_rows.append((T["d_company"], "; ".join(ov["company"])))
        # Tutti i soci/amministratori, non solo quelli con ruolo dirigenziale.
        partners = ov.get("partners") or ov["admins"]
        if partners:
            d_rows.append((T["d_admins"], "; ".join(partners)))
        if ov["whois_summary"]:
            d_rows.append((T["d_whois"], ov["whois_summary"][:200]))
        if ov["ip"]:
            net_txt = (
                ov["ip"]
                + (f" ({ov['loc']})" if ov["loc"] else "")
                + (f" - {ov['isp']}" if ov["isp"] else "")
            )
            d_rows.append((T["d_ip"], net_txt))
        if ov["subdomains"]:
            d_rows.append(
                (
                    T["d_subdomains"],
                    f"{len(ov['subdomains'])}: " + ", ".join(ov["subdomains"][:10]),
                )
            )
        if ov["emails"]:
            d_rows.append((T["d_emails"], ", ".join(ov["emails"][:10])))
        if ov["phones"]:
            d_rows.append((T["d_phones"], ", ".join(ov["phones"][:10])))
        if ov["crypto"]:
            d_rows.append(
                (
                    T["d_crypto"],
                    "; ".join(
                        f"{k}: {', '.join(short(a) for a in v)}"
                        for k, v in ov["crypto"].items()
                    ),
                )
            )
        identity = t.get("identity") or {}
        if identity:
            d_rows.append(
                (str(identity.get("label", "")), str(identity.get("value", "")))
            )
            if identity.get("registered_name"):
                d_rows.append(
                    (
                        "Denominazione registrata"
                        if lang == "it"
                        else "Registered name",
                        str(identity["registered_name"]),
                    )
                )
            if identity.get("status"):
                d_rows.append(
                    ("Stato" if lang == "it" else "Status", str(identity["status"]))
                )
            if identity.get("caveat"):
                d_rows.append(
                    ("Limite" if lang == "it" else "Limit", str(identity["caveat"]))
                )
        ofac_matches = [str(v) for v in (t.get("ofac_matches") or [])]
        if ofac_matches:
            d_rows.append(
                (
                    "Controllo OFAC",
                    ("SEGNALATO: " if lang == "it" else "MATCH: ")
                    + ", ".join(ofac_matches),
                )
            )
        elif t.get("type") in ("wallet_tron", "wallet_blockchain") and identity.get(
            "ofac_checked"
        ):
            d_rows.append(
                (
                    "Controllo OFAC",
                    "nessuna corrispondenza"
                    if lang == "it"
                    else "no match",
                )
            )
        if t.get("attachments"):
            kinds = sorted({str(a.get("kind", "")) for a in t["attachments"] if isinstance(a, dict)})
            d_rows.append(
                (
                    "Allegati forensi" if lang == "it" else "Forensic attachments",
                    f"{len(t['attachments'])}: " + ", ".join(kinds),
                )
            )
        if d_rows:
            story.append(
                table(
                    [[P(k, "cellb"), P(v, "cell")] for k, v in d_rows],
                    [40 * mm, 138 * mm],
                )
            )
        verdict = t.get("verdict") or {}
        if isinstance(verdict, dict) and verdict.get("verdict"):
            story.append(Paragraph(T["d_verdict"], styles["h2keep"]))
            vlabel = str(verdict["verdict"])
            vcolor = VERDICT_HEX.get(vlabel, "#555555")
            story.append(
                Paragraph(
                    f'<font color="{vcolor}"><b>{escape(vlabel)}</b></font>'
                    f" (punteggio rischio {verdict.get('score', '?')}/100"
                    + (" — dati insufficienti" if verdict.get("insufficient_data") else "")
                    + ")",
                    styles["body"],
                )
            )
            for reason in verdict.get("reasons") or []:
                story.append(
                    Paragraph(
                        "&bull; " + escape(_clean_detail(str(reason))),
                        styles["bullet"],
                    )
                )
        if not d_rows and not t["reasons"]:
            has_found = any(
                r["outcome"] == "found" for r in t.get("sources_consulted") or []
            )
            story.append(P(T["raw_only" if has_found else "nothing_found"], "small"))
        srcs = t.get("sources_consulted") or []
        if srcs:
            story.append(Paragraph(T["src_title"], styles["h2"]))
            labels = {
                "found": T["out_found"],
                "not_found": T["out_not_found"],
                "error": T["out_error"],
                "skipped": T["out_skipped"],
            }
            story.append(
                table(
                    [[P(c, "cellb") for c in T["src_cols"]]]
                    + [
                        [
                            P(r["source"], "cellsm"),
                            P(labels.get(r["outcome"], r["outcome"]), "cell"),
                            P(
                                _source_detail_text(r, T, lang),
                                "cell",
                            ),
                        ]
                        for r in srcs
                    ],
                    [52 * mm, 44 * mm, 82 * mm],
                )
            )
        if t["reasons"]:
            story.append(Paragraph(T["d_findings"], styles["h2keep"]))
            for idx, (sev, title, detail, basis) in enumerate(t["reasons"]):
                title, detail = _reason_text(t, idx, title, detail, lang)
                detail = _clean_detail(detail)
                txt = f"<b>[{sev.upper()}] {escape(title)}</b> - {escape(detail)}"
                if basis:
                    txt += f" <i>(fonte: {escape(basis)})</i>"
                story.append(Paragraph("&bull; " + txt, styles["bullet"]))
        if t.get("report_path"):
            story.append(Spacer(1, 2))
            story.append(
                Paragraph(
                    f"<i>{T['d_source']}: {escape(t['report_path'])}</i>",
                    styles["small"],
                )
            )

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 6.8)
        canvas.setFillColor(GREY)
        max_width = A4[0] - 36 * mm
        line1 = T["footer_line1"].format(v=VERSION, d=today)
        canvas.drawString(18 * mm, 11 * mm, line1)
        page_txt = f"Pagina {doc.page}" if lang == "it" else f"Page {doc.page}"
        canvas.drawRightString(A4[0] - 18 * mm, 11 * mm, page_txt)
        # Riga 2: disclaimer intero, troncato con ellissi solo se non entra.
        line2 = _fit_width(T["footer_line2"], "Helvetica", 6.8, max_width)
        canvas.drawString(18 * mm, 6.5 * mm, line2)
        canvas.restoreState()

    doc = _NetworkDocTemplate(
        path,
        pagesize=A4,
        topMargin=16 * mm,
        bottomMargin=14 * mm,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        title=T["title"],
    )
    doc.multiBuild(story, onFirstPage=footer, onLaterPages=footer)
    return path
