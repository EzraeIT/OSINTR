"""Terminal helpers: progress display usable with or without tqdm."""

from __future__ import annotations

import sys
from typing import Any, Sequence, TextIO

try:
    from tqdm import tqdm

    HAVE_TQDM = True
except ImportError:  # pragma: no cover - depends on optional dependency
    tqdm = None
    HAVE_TQDM = False


class Progress:
    """Step counter; writes to ``out`` (stderr-safe, injectable for tests)."""

    def __init__(
        self, steps: Sequence[str], out: TextIO | None = None, use_tqdm: bool = True
    ) -> None:
        self.steps = list(steps)
        self.total = max(len(self.steps), 1)
        self.current = 0
        self.out = out or sys.stdout
        self.bar: Any = None
        if use_tqdm and HAVE_TQDM and tqdm is not None:
            self.bar = tqdm(
                total=self.total,
                ncols=70,
                bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt}",
                file=self.out,
            )

    def step(self, label: str) -> None:
        self.current += 1
        if self.bar is not None:
            self.bar.set_description(label[:25])
            self.bar.update(1)
            return
        filled = int(30 * self.current / self.total)
        bar = "#" * filled + "-" * (30 - filled)
        print(
            f"\r[{bar}] {self.current}/{self.total} {label[:30]:<30}",
            end="",
            flush=True,
            file=self.out,
        )
        if self.current == self.total:
            print(file=self.out)

    def close(self) -> None:
        if self.bar is not None:
            self.bar.close()


# ---------------------------------------------------------------------------
# Printing helpers for the follow-leads tree, correlations and diffs
# (ported verbatim from the legacy CLI; they write to stdout).
# ---------------------------------------------------------------------------


def print_tree_summary(node, indent=""):
    """Stampa un riepilogo leggibile dell'albero di scansione a fine esecuzione."""
    reason = f"  [{node['lead_reason']}]" if "lead_reason" in node else ""
    skipped = "  (già visitato, saltato)" if "skipped" in node else ""
    print(f"{indent}{node['target']} ({node['type']}){reason}{skipped}")
    for child in node.get("children", []):
        print_tree_summary(child, indent + "  ")


def print_correlation_report(correlations, total_targets):
    print(f"\nAnalizzati {total_targets} target unici.\n")
    if not correlations:
        print("Nessun collegamento trovato tra i target analizzati.")
        return

    strong = [c for c in correlations if c["strength"] == "strong"]
    weak = [c for c in correlations if c["strength"] == "weak"]

    if strong:
        print("=" * 70)
        print(
            f"COLLEGAMENTI FORTI ({len(strong)}) - stesso identificatore univoco, coincidenza quasi impossibile"
        )
        print("=" * 70)
        for c in strong:
            print(f"\n[{c['type']}] {c['value']}")
            print(f"  Presente in {len(c['targets'])} target:")
            for t in c["targets"]:
                print(f"    - {t}")

    if weak:
        print("\n" + "=" * 70)
        print(
            f"COLLEGAMENTI DA VERIFICARE ({len(weak)}) - infrastruttura condivisa, potrebbe essere coincidenza"
        )
        print("=" * 70)
        for c in weak:
            print(f"\n[{c['type']}] {c['value']}")
            print(f"  Presente in {len(c['targets'])} target:")
            for t in c["targets"]:
                print(f"    - {t}")


def print_diff(diff, target):
    print(f"\nConfronto per {target}")
    print(f"  Scansione precedente: {diff['old_scan_date']}")
    print(f"  Scansione attuale:    {diff['new_scan_date']}")
    print()
    if not diff["changes"]:
        print("Nessuna differenza rilevata tra le due scansioni.")
        return
    print(f"Rilevate {len(diff['changes'])} categorie di cambiamento:\n")
    for category, change in diff["changes"].items():
        print(f"[{category}]")
        if isinstance(change, dict) and "aggiunti" in change:
            if change["aggiunti"]:
                print(f"  + aggiunti: {', '.join(str(x) for x in change['aggiunti'])}")
            if change["rimossi"]:
                print(f"  - rimossi: {', '.join(str(x) for x in change['rimossi'])}")
        else:
            print(f"  prima: {change.get('prima')}")
            print(f"  ora:   {change.get('ora')}")
        print()
