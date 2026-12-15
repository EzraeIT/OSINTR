#!/usr/bin/env python3
"""Rigenera il rapporto di rete (PDF + correlazioni) da JSON gia' salvati.

Uso:
    python3 scripts/regenerate_network_pdf.py \
        --input-dir /tmp/caso \
        --output /tmp/caso/rete_esempio.pdf \
        --analyst Analista --case-ref ESEMPIO-CTA-001

Nessuna nuova scansione in rete: legge solo i ``*.json`` della cartella
(escluso ``*_correlazioni.json``), ricostruisce i casi forensi offline
(``case_from_scan_offline``) per i domini, ricalcola le correlazioni con
``find_correlations`` e renderizza ``network_pdf``. L'ordine dei target
segue ``scanned_at`` (quello della scansione originale).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from osintr.analysis.correlation import find_correlations
from osintr.persistence.reports import render_pdf_atomic
from osintr.presentation.network_pdf import render_network_report
from osintr.use_cases.scan_case import case_from_scan_offline
from osintr.use_cases.scan_network import NetworkEntry, build_network_case


def load_reports(input_dir: str) -> list[dict]:
    reports = []
    for name in sorted(os.listdir(input_dir)):
        if not name.endswith(".json") or name.endswith("_correlazioni.json"):
            continue
        with open(os.path.join(input_dir, name), encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict) or "target" not in data:
            print(f"[!] ignorato (non e' un report target): {name}")
            continue
        data["_report_file"] = name
        reports.append(data)
    reports.sort(key=lambda d: (str(d.get("scanned_at") or ""), str(d.get("target"))))
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--analyst", default="Analista")
    parser.add_argument("--case-ref", default="ESEMPIO-CTA-001")
    parser.add_argument("--lang", default="it")
    args = parser.parse_args(argv)

    reports = load_reports(args.input_dir)
    if len(reports) < 2:
        print(f"[!] servono almeno 2 report, trovati {len(reports)}")
        return 1
    entries: list[NetworkEntry] = []
    by_target: dict[str, dict] = {}
    for data in reports:
        target = str(data.get("target_normalized") or data.get("target"))
        target_type = str(data.get("type") or "unknown")
        case = None
        if target_type == "domain":
            try:
                case = case_from_scan_offline(data, lang=args.lang)
            except Exception as exc:  # il target resta nel rapporto senza caso
                print(f"[!] {target}: caso offline non ricostruito ({exc})")
        entries.append(
            NetworkEntry(
                target,
                target_type,
                data,
                case,
                f"./report_esempio/{data['_report_file']}",
            )
        )
        by_target[target] = data
    correlations = find_correlations(by_target)
    net_case = build_network_case(
        entries,
        correlations,
        analyst=args.analyst,
        case_ref=args.case_ref,
        lang=args.lang,
    )
    render_pdf_atomic(
        render_network_report, net_case, args.output, lang=args.lang
    )
    corr_path = os.path.splitext(args.output)[0] + "_correlazioni.json"
    with open(corr_path, "w", encoding="utf-8") as handle:
        json.dump(
            {"targets": sorted(by_target.keys()), "correlations": correlations},
            handle,
            indent=2,
            ensure_ascii=False,
        )
        handle.write("\n")
    print(f"Rapporto di rete: {args.output} ({len(entries)} target, "
          f"{len(correlations)} identificativi condivisi)")
    print(f"Dettaglio correlazioni (JSON): {corr_path}")
    for entry in entries:
        case = entry.case
        level = ""
        codes: list[str] = []
        if isinstance(case, dict):
            level = str((case.get("assessment") or {}).get("level") or "")
            codes = [str(f.get("code")) for f in case.get("findings") or []]
        print(f"  {entry.target} [{entry.target_type}] level={level or '-'} "
              f"findings={','.join(codes) or '-'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
