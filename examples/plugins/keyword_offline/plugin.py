"""Plugin di esempio, completamente offline.

Protocollo osintr: legge un oggetto JSON da stdin
({schema_version, plugin, target_type, target, report}) e scrive su
stdout {"findings": [...]}. Non usa rete ne' filesystem: analizza solo
il target e il report gia' raccolto da osintr (permesso read_report).
"""

import json
import sys

KEYWORDS = ("login", "password", "wallet", "seed phrase", "private key")


def main() -> int:
    payload = json.load(sys.stdin)
    target = str(payload.get("target") or "")
    report = payload.get("report") or {}
    findings = []

    if "xn--" in target.lower():
        findings.append(
            {
                "code": "punycode-domain",
                "severity": "medium",
                "confidence": "medium",
                "kind": "interpretation",
                "title": "Dominio in punycode (xn--)",
                "detail": (
                    "Il target usa la codifica punycode: verificare che "
                    "non imiti un dominio noto con caratteri omografi."
                ),
                "params": {"target": target},
            }
        )

    report_text = json.dumps(report, ensure_ascii=False).lower()
    found = [word for word in KEYWORDS if word in report_text]
    if found:
        findings.append(
            {
                "code": "sensitive-keywords-in-report",
                "severity": "low",
                "confidence": "low",
                "kind": "interpretation",
                "title": "Parole chiave sensibili nel report",
                "detail": (
                    "Nel report compaiono termini legati a credenziali o "
                    "wallet: " + ", ".join(found) + ". Da verificare nel "
                    "contesto, non e' di per se' un segnale di truffa."
                ),
                "params": {"keywords": found},
            }
        )

    json.dump({"findings": findings}, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
