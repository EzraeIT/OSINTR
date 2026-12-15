"""Forensics di un file .eml locale (stdlib ``email``, nessuna rete).

Analizza header Received, esiti SPF/DKIM/DMARC dichiarati negli header
di autenticazione, allineamento From/Return-Path/Reply-To, Message-ID,
X-Mailer, allegati (solo hash/tipo/dimensione, mai aperti o eseguiti)
e URL nel corpo. Produce segnali di spoofing motivati.

Limite onesto: gli header possono essere falsificati a monte; gli esiti
di autenticazione sono quelli dichiarati dal server ricevente che ha
scritto Authentication-Results, non una riverifica crittografica.
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_EXECUTABLE_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf",
    ".jar", ".com", ".msi", ".dll", ".hta", ".lnk", ".iso", ".img",
}
_MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().lower().strip("<>") if "@" in address else ""


def _aligned(a: str, b: str) -> bool:
    """Allineamento rilassato: stesso dominio o sottodominio."""
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def analyze_eml_bytes(data: bytes, filename: str = "") -> dict[str, Any]:
    msg = BytesParser(policy=policy.default).parsebytes(data)

    def header(name: str) -> str:
        value = msg.get(name)
        return str(value).strip() if value is not None else ""

    from_addrs = [a for _, a in getaddresses([header("From")]) if a]
    return_path = header("Return-Path").strip("<>")
    reply_to = [a for _, a in getaddresses([header("Reply-To")]) if a]
    from_domain = _domain(from_addrs[0]) if from_addrs else ""
    return_domain = _domain(return_path)
    reply_domains = [_domain(a) for a in reply_to]

    auth_results: dict[str, str] = {}
    for raw in msg.get_all("Authentication-Results", []):
        for mech, result in _AUTH_RE.findall(str(raw)):
            auth_results.setdefault(mech.lower(), result.lower())
    received_spf = header("Received-SPF").lower()
    if "spf" not in auth_results and received_spf:
        auth_results["spf"] = received_spf.split()[0].strip("():") if received_spf.split() else ""

    received_chain = [str(h).strip() for h in msg.get_all("Received", [])]
    date_raw = header("Date")
    date_iso = None
    if date_raw:
        try:
            date_iso = parsedate_to_datetime(date_raw).isoformat()
        except (TypeError, ValueError):
            date_iso = None

    attachments: list[dict[str, Any]] = []
    urls: set[str] = set()
    for part in msg.walk():
        filename_part = part.get_filename()
        if filename_part:
            payload = part.get_payload(decode=True) or b""
            ext = Path(filename_part).suffix.lower()
            attachments.append(
                {
                    "filename": filename_part,
                    "content_type": part.get_content_type(),
                    "size_bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "executable_extension": ext in _EXECUTABLE_EXT,
                    "macro_extension": ext in _MACRO_EXT,
                    "double_extension": len(Path(filename_part).suffixes) > 1
                    and ext in _EXECUTABLE_EXT | _MACRO_EXT,
                }
            )
        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                text = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                text = payload.decode("utf-8", "replace")
            if isinstance(text, str):
                urls.update(u.rstrip(".,;") for u in _URL_RE.findall(text))

    signals: list[dict[str, Any]] = []

    def signal(code: str, severity: str, detail: str) -> None:
        signals.append(
            {"code": code, "severity": severity, "confidence": "high", "detail": detail}
        )

    for mech in ("spf", "dkim", "dmarc"):
        result = auth_results.get(mech)
        if result in ("fail", "hardfail"):
            signal(
                "EMAIL_AUTH_FAIL",
                "high",
                f"{mech.upper()} dichiarato fail dal server ricevente",
            )
        elif result in ("softfail", "neutral", "none", "temperror", "permerror"):
            signal(
                "EMAIL_AUTH_WEAK",
                "medium",
                f"{mech.upper()} dichiarato {result}: autenticazione debole/assente",
            )
    if from_domain and return_domain and not _aligned(from_domain, return_domain):
        signal(
            "EMAIL_FROM_RETURN_MISMATCH",
            "medium",
            f"From @{from_domain} non allineato con Return-Path @{return_domain}",
        )
    for domain in reply_domains:
        if from_domain and domain and not _aligned(from_domain, domain):
            signal(
                "EMAIL_REPLY_TO_MISMATCH",
                "medium",
                f"Reply-To @{domain} diverso dal From @{from_domain}: "
                "le risposte andrebbero a un altro dominio",
            )
    if not header("Message-ID"):
        signal("EMAIL_NO_MESSAGE_ID", "low", "Message-ID assente: insolito per posta legittima")
    elif from_domain:
        mid_domain = _domain(header("Message-ID").strip("<>"))
        if mid_domain and not _aligned(from_domain, mid_domain):
            signal(
                "EMAIL_MESSAGE_ID_MISMATCH",
                "low",
                f"Message-ID @{mid_domain} non allineato con From @{from_domain}",
            )
    if not received_chain:
        signal(
            "EMAIL_NO_RECEIVED",
            "medium",
            "nessun header Received: file forse non transitato da un server reale",
        )
    for att in attachments:
        if att["executable_extension"] or att["double_extension"]:
            signal(
                "EMAIL_EXECUTABLE_ATTACHMENT",
                "high",
                f"allegato eseguibile {att['filename']} (hash registrato, mai aperto)",
            )
        elif att["macro_extension"]:
            signal(
                "EMAIL_MACRO_ATTACHMENT",
                "medium",
                f"allegato Office con macro {att['filename']} (mai aperto)",
            )
    # Spoofing forte: autenticazione fallita + disallineamento mittente.
    codes = {s["code"] for s in signals}
    if "EMAIL_AUTH_FAIL" in codes and codes & {
        "EMAIL_FROM_RETURN_MISMATCH",
        "EMAIL_REPLY_TO_MISMATCH",
    }:
        signal(
            "EMAIL_SPOOFING_STRONG",
            "high",
            "autenticazione fallita e mittente disallineato: spoofing probabile",
        )

    return {
        "file": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "headers": {
            "from": header("From"),
            "to": header("To"),
            "subject": header("Subject"),
            "date": date_raw,
            "date_iso": date_iso,
            "message_id": header("Message-ID"),
            "return_path": return_path,
            "reply_to": header("Reply-To"),
            "x_mailer": header("X-Mailer") or header("User-Agent"),
        },
        "domains": {
            "from": from_domain,
            "return_path": return_domain,
            "reply_to": reply_domains,
            "from_return_aligned": _aligned(from_domain, return_domain),
        },
        "authentication": auth_results,
        "received_chain": received_chain,
        "attachments": attachments,
        "urls": sorted(urls),
        "findings": signals,
        "limits": (
            "Header falsificabili a monte; esiti SPF/DKIM/DMARC dichiarati dal "
            "server ricevente, non riverificati crittograficamente. Allegati "
            "mai aperti o eseguiti."
        ),
    }


def analyze_eml_file(path: str) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(f"file non trovato: {path}")
    return analyze_eml_bytes(file_path.read_bytes(), filename=str(path))
