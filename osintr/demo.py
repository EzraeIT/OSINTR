"""Demo offline di osintr (``osintr --demo``).

Mostra in pochi secondi, senza chiavi API e senza rete, come osintr
presenta un caso: target, segnali raccolti, correlazioni e verdetto
motivato. I dati sono un caso campione incorporato nel codice, con
nomi e identificatori fittizi: nessuna persona reale, nessuna chiave,
nessuna chiamata di rete. Funziona anche su iPhone/iSH.
"""

from __future__ import annotations

# Caso campione: piattaforma crypto fittizia. I pesi dei segnali sono
# quelli documentati in VERDICT_RULES.md (red flag contenuto e
# registri regolatori); il punteggio totale e' la somma dei segnali.
DEMO_CASE = {
    "target": "cripto-esempio.com (dominio fittizio di esempio)",
    "societa_dichiarata": "CRIPTO ESEMPIO, UNIPESSOAL LDA (dati fittizi)",
    "segnali": [
        ("WEB_NOINDEX", 8, "sito nascosto ai motori di ricerca (noindex/nofollow)"),
        ("WEB_CLIENT_AREA", 5, "area clienti con piattaforma di accesso"),
        ("WEB_CRYPTO_ARBITRAGE", 15, "promozione di arbitraggio crypto verso clienti"),
        (
            "REG_CASP_ASSENTE",
            20,
            "societa' assente dal registro ESMA dei CASP autorizzati MiCA, "
            "pur offrendo servizi crypto ai clienti",
        ),
        (
            "ENT_VAT_INVALID",
            10,
            "partita IVA dichiarata sul sito non valida nel controllo VIES",
        ),
        (
            "DOMINIO_GIOVANE",
            5,
            "dominio registrato da pochi mesi, intestatario nascosto da privacy WHOIS",
        ),
    ],
    "correlazioni": [
        "dominio -> societa' dichiarata nel footer (stesso nome, registro PT)",
        "societa' -> oggetto sociale limitato al patrimonio proprio, "
        "in contraddizione con l'area clienti del sito",
        "dominio -> varianti typosquat registrate (.net, .online)",
    ],
    "attenuanti": [
        "nessun avviso CONSOB trovato al momento del controllo",
        "nessuna segnalazione malware/phishing dai motori consultati",
    ],
}


def demo_verdict(case: dict = DEMO_CASE) -> tuple[str, int]:
    """Verdetto demo con le stesse soglie del motore reale."""
    score = sum(peso for _, peso, _ in case["segnali"])
    # Le attenuanti riducono ma non azzerano: come nel motore reale,
    # un segnale presente impedisce il verdetto PULITO.
    score = max(score - 30, 0)
    if score >= 60:
        label = "ALTO RISCHIO"
    elif score >= 30:
        label = "SOSPETTO"
    elif score > 0:
        label = "DA VERIFICARE"
    else:
        label = "PULITO"
    return label, score


def run_demo() -> int:
    """Stampa il caso campione e restituisce 0. Nessuna rete, nessuna chiave."""
    case = DEMO_CASE
    label, score = demo_verdict(case)
    print("=" * 64)
    print("OSINTR - DEMO OFFLINE (nessuna chiave, nessuna rete)")
    print("Caso campione con dati fittizi incorporati nel programma.")
    print("=" * 64)
    print(f"\nTarget: {case['target']}")
    print(f"Societa' dichiarata: {case['societa_dichiarata']}")
    print("\nSegnali raccolti (peso = contributo al punteggio):")
    for codice, peso, descrizione in case["segnali"]:
        print(f"  [{codice}] +{peso}  {descrizione}")
    print("\nCorrelazioni:")
    for riga in case["correlazioni"]:
        print(f"  - {riga}")
    print("\nElementi attenuanti (riducono, non azzerano):")
    for riga in case["attenuanti"]:
        print(f"  - {riga}")
    print("\n" + "-" * 64)
    print(f"VERDETTO: {label} (punteggio {score})")
    print(
        "Motivo: servizi crypto ai clienti senza autorizzazione CASP, "
        "sito nascosto ai motori di ricerca e oggetto sociale in "
        "contraddizione con l'area clienti. Non e' una prova di truffa: "
        "e' un giudizio motivato sui segnali, da verificare con le fonti."
    )
    print("-" * 64)
    print(
        "\nProssimi passi reali: osintr --setup (chiavi gratuite opzionali), "
        "poi osintr esempio.com --pdf"
    )
    return 0
