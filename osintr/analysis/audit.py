"""Gate di autorizzazione e audit log per analisi sensibili.

Alcune analisi (stima di posizione da osservazioni di celle, ricostruzione
di movimenti da record di posizione) sono consentite SOLO su dati in
possesso legittimo dell'utente (consenso dell'interessato, ordine
dell'autorità, caso forense autorizzato, dispositivo proprio) e SOLO con
autorizzazione esplicita, riferimento al caso e provenienza documentata
dei dati.

Questo modulo non fa alcuna rete e non accede a dati: fornisce solo il
controllo obbligatorio (``require_authorization``) e un registro
in-memory delle operazioni eseguite (``AuditLog``), da conservare dal
chiamante insieme al caso. Ogni funzione sensibile deve chiamare
``require_authorization`` prima di qualsiasi calcolo e registrare
l'operazione nell'audit log quando ne viene fornito uno.

Vietato: tracciamento live di persone o dispositivi, localizzazione di
un privato senza base legittima, uso di dati ottenuti illecitamente.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

__all__ = [
    "AuditEntry",
    "AuditLog",
    "require_authorization",
]


def require_authorization(
    authorized: bool,
    case_ref: str,
    provenance: str,
) -> None:
    """Verifica il gate di autorizzazione per un'analisi sensibile.

    Solleva ``ValueError`` se l'analisi non è esplicitamente autorizzata,
    se manca il riferimento al caso o se manca la provenienza dei dati.
    La provenienza deve indicare da dove provengono i dati e su quale
    base legittima sono in possesso dell'utente (es. "consenso",
    "ordine dell'autorità", "caso forense autorizzato", "dispositivo
    proprio").
    """
    if not authorized:
        raise ValueError(
            "analisi non autorizzata: passare authorized=True solo per "
            "dati in possesso legittimo (consenso, ordine dell'autorità, "
            "caso forense autorizzato, dispositivo proprio)"
        )
    if not isinstance(case_ref, str) or not case_ref.strip():
        raise ValueError("case_ref obbligatorio: riferimento al caso")
    if not isinstance(provenance, str) or not provenance.strip():
        raise ValueError(
            "provenance obbligatoria: fonte e base legittima dei dati"
        )


@dataclass(frozen=True)
class AuditEntry:
    """Una voce del registro di audit di un'analisi sensibile."""

    timestamp: str
    actor: str
    case_ref: str
    provenance: str
    action: str
    details: str

    def to_dict(self) -> dict[str, str]:
        return {
            "timestamp": self.timestamp,
            "actor": self.actor,
            "case_ref": self.case_ref,
            "provenance": self.provenance,
            "action": self.action,
            "details": self.details,
        }


@dataclass
class AuditLog:
    """Registro in-memory delle analisi sensibili eseguite.

    Il chiamante è responsabile di conservarlo insieme al caso (ad
    esempio serializzandolo con ``to_dict``). Non scrive su disco da
    solo: è un semplice contenitore in memoria.
    """

    entries: list[AuditEntry] = field(default_factory=list)

    def record(
        self,
        action: str,
        *,
        actor: str,
        case_ref: str,
        provenance: str,
        details: str = "",
    ) -> AuditEntry:
        """Aggiunge una voce al registro e la restituisce."""
        entry = AuditEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            actor=actor or "non specificato",
            case_ref=case_ref,
            provenance=provenance,
            action=action,
            details=details,
        )
        self.entries.append(entry)
        return entry

    def to_dict(self) -> dict[str, list[dict[str, str]]]:
        return {"entries": [entry.to_dict() for entry in self.entries]}

    def __len__(self) -> int:
        return len(self.entries)
