"""Lingua di presentazione report (IT/EN), unica fonte.

I dati persistiti restano invariati (verdetti canonici IT, dettagli
finding come raccolti): qui si traducono solo etichette e chrome dei
report. Lingua sconosciuta = italiano, mai crash.
"""

from __future__ import annotations

SUPPORTED = ("it", "en")

VERDICT_LABELS = {
    "it": {
        "PULITO": "PULITO",
        "DA VERIFICARE": "DA VERIFICARE",
        "SOSPETTO": "SOSPETTO",
        "ALTO RISCHIO": "ALTO RISCHIO",
    },
    "en": {
        "PULITO": "CLEAN",
        "DA VERIFICARE": "NEEDS CHECKING",
        "SOSPETTO": "SUSPICIOUS",
        "ALTO RISCHIO": "HIGH RISK",
    },
}

STRINGS = {
    "it": {
        "case_report": "Rapporto di caso osintr",
        "executive": "Sintesi esecutiva (una pagina)",
        "decision_basis": "Base della decisione",
        "key_evidence": "Prove principali",
        "key_links": "Collegamenti principali",
        "timeline_key": "Timeline essenziale",
        "uncertainties": "Incertezze",
        "next_checks": "Prossime verifiche",
        "entity_resolution": "Risoluzione entità e omonimie",
        "targets_verdicts": "Target e verdetti",
        "correlations": "Correlazioni (identificatori condivisi)",
        "graph_analytics": "Analitica del grafo",
        "timeline": "Timeline (solo date da evidenze/eventi caso)",
        "findings": "Finding",
        "sources_coverage": "Fonti, errori e copertura",
        "evidence_hash": "Evidenze e hash",
        "limits_method": "Limiti e metodo",
        "network_verdict": "Verdetto di rete (dai dati sorgente)",
        "verdicts_by_target": "Verdetti per target",
        "no_verdicts": "nessun verdetto per target",
        "none_collected": "Nessuno dai dati raccolti.",
        "not_scanned": "non scansionato",
        "evidence_confidence": "confidenza evidenza",
        "identity_not_attributed": "identità non attribuita",
        "skip_content": "Salta al contenuto",
        "sections": "Sezioni del rapporto",
        "offline_note": "file unico offline, nessuna risorsa esterna, nessuno script",
        "generated_offline": "Generato offline",
        "case": "Caso",
        "analyst": "Analista",
        "scanned": "scansionati",
        "data_language_note": "Etichette tradotte; dettagli e note dai dati sorgente restano nella lingua originale.",
        "nav_executive": "Sintesi esecutiva", "nav_correlations": "Correlazioni", "nav_graph": "Analitica grafo", "nav_sources": "Fonti/errori/copertura", "nav_evidence": "Evidenze/hash", "nav_limits": "Limiti", "page": "Pagina",
        "of": "di",
        "executive_title": "SINTESI ESECUTIVA — osintr",
        "case_title_pdf": "RAPPORTO DI CASO — osintr",
    },
    "en": {
        "case_report": "osintr case report",
        "executive": "Executive summary (one page)",
        "decision_basis": "Basis for the decision",
        "key_evidence": "Key evidence",
        "key_links": "Key links",
        "timeline_key": "Essential timeline",
        "uncertainties": "Uncertainties",
        "next_checks": "Next checks",
        "entity_resolution": "Entity resolution and name collisions",
        "targets_verdicts": "Targets and verdicts",
        "correlations": "Correlations (shared identifiers)",
        "graph_analytics": "Graph analytics",
        "timeline": "Timeline (dates from evidence/case events only)",
        "findings": "Findings",
        "sources_coverage": "Sources, errors and coverage",
        "evidence_hash": "Evidence and hashes",
        "limits_method": "Limits and method",
        "network_verdict": "Network verdict (from source data)",
        "verdicts_by_target": "Verdicts by target",
        "no_verdicts": "no per-target verdicts",
        "none_collected": "None from the collected data.",
        "not_scanned": "not scanned",
        "evidence_confidence": "evidence confidence",
        "identity_not_attributed": "identity not attributed",
        "skip_content": "Skip to content",
        "sections": "Report sections",
        "offline_note": "single offline file, no external resources, no scripts",
        "generated_offline": "Generated offline",
        "case": "Case",
        "analyst": "Analyst",
        "scanned": "scanned",
        "data_language_note": "Labels translated; details and notes from source data remain in their original language.",
        "nav_executive": "Executive summary", "nav_correlations": "Correlations", "nav_graph": "Graph analytics", "nav_sources": "Sources/errors/coverage", "nav_evidence": "Evidence/hashes", "nav_limits": "Limits", "page": "Page",
        "of": "of",
        "executive_title": "EXECUTIVE SUMMARY — osintr",
        "case_title_pdf": "CASE REPORT — osintr",
    },
}


def normalize_lang(lang: object) -> str:
    value = str(lang or "it").strip().lower().replace("_", "-")
    return "en" if value.startswith("en") else "it"


def verdict_label(verdict: object, lang: object = "it") -> str:
    text = str(verdict or "")
    return VERDICT_LABELS[normalize_lang(lang)].get(text, text)


def t(lang: object, key: str) -> str:
    return STRINGS[normalize_lang(lang)].get(key, STRINGS["it"].get(key, key))
