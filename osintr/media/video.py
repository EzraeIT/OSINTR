"""Analisi di video e testo OCR fornito da un motore esterno.

Limiti obbligatori: verifica tecnica di contenuti, mai riconoscimento
facciale e mai attribuzione di identita'. L'OCR NON e' implementato da
zero: questo modulo accetta testo OCR fornito da un motore esterno e
lo normalizza/valida. Nessun I/O di rete ne' filesystem.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

__all__ = [
    "OCRResult",
    "VideoFrame",
    "analyze_video_integrity",
    "analyze_video_metadata",
    "extract_frame_info",
    "normalize_ocr_text",
    "validate_ocr_result",
]


def _require_mapping(value: Any, nome: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{nome} deve essere un mapping")
    return value


def _positive_number(value: Any, nome: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{nome} deve essere un numero") from None
    if number <= 0:
        raise ValueError(f"{nome} deve essere positivo")
    return number


@dataclass(frozen=True)
class VideoFrame:
    """Struttura di un frame fornito (indice, timestamp, hash opzionale)."""

    index: int
    timestamp_seconds: float
    ahash: str = ""
    description: str = ""

    def __post_init__(self) -> None:
        if self.index < 0:
            raise ValueError("index non puo' essere negativo")
        if self.timestamp_seconds < 0:
            raise ValueError("timestamp_seconds non puo' essere negativo")


@dataclass(frozen=True)
class OCRResult:
    """Testo OCR fornito da un motore esterno, con confidenza e lingua."""

    text: str
    engine: str
    confidence: float
    language: str = ""
    source: str = ""

    def __post_init__(self) -> None:
        if not self.text.strip():
            raise ValueError("text non puo' essere vuoto")
        if not self.engine.strip():
            raise ValueError("engine non puo' essere vuoto")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence deve essere tra 0 e 1")


def analyze_video_metadata(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Normalizza e controlla i metadati video forniti."""
    metadata = _require_mapping(metadata, "metadata")
    duration = metadata.get("duration_seconds")
    if duration is None:
        raise ValueError("duration_seconds mancante")
    duration = _positive_number(duration, "duration_seconds")
    width = metadata.get("width")
    height = metadata.get("height")
    if width is not None and int(width) <= 0:
        raise ValueError("width deve essere positiva")
    if height is not None and int(height) <= 0:
        raise ValueError("height deve essere positiva")
    fps = metadata.get("fps")
    if fps is not None:
        fps = _positive_number(fps, "fps")
    codec = str(metadata.get("codec") or "") or None
    container = str(metadata.get("container") or "") or None
    return {
        "duration_seconds": duration,
        "width": int(width) if width is not None else None,
        "height": int(height) if height is not None else None,
        "resolution": f"{width}x{height}" if width and height else None,
        "fps": fps,
        "codec": codec,
        "container": container,
        "bitrate_kbps": metadata.get("bitrate_kbps"),
        "has_audio": bool(metadata.get("has_audio", False)),
        "created_at": str(metadata.get("created_at") or "") or None,
        "software": str(metadata.get("software") or "") or None,
    }


def extract_frame_info(frames: Sequence[VideoFrame | Mapping[str, Any]]) -> dict[str, Any]:
    """Riepilogo dei frame forniti: conteggio, copertura, duplicati per hash."""
    if not frames:
        raise ValueError("frames non puo' essere vuoto")
    norm: list[VideoFrame] = []
    for item in frames:
        if isinstance(item, VideoFrame):
            norm.append(item)
        elif isinstance(item, Mapping):
            norm.append(VideoFrame(
                index=int(item.get("index", 0)),
                timestamp_seconds=float(item.get("timestamp_seconds", 0)),
                ahash=str(item.get("ahash", "") or ""),
                description=str(item.get("description", "") or ""),
            ))
        else:
            raise ValueError("ogni frame deve essere VideoFrame o mapping")
    norm.sort(key=lambda f: f.timestamp_seconds)
    hashes = [f.ahash for f in norm if f.ahash]
    duplicates = len(hashes) - len(set(hashes))
    gaps: list[float] = []
    for prev, cur in zip(norm, norm[1:]):
        gaps.append(round(cur.timestamp_seconds - prev.timestamp_seconds, 3))
    return {
        "frame_count": len(norm),
        "first_timestamp": norm[0].timestamp_seconds,
        "last_timestamp": norm[-1].timestamp_seconds,
        "coverage_seconds": round(norm[-1].timestamp_seconds - norm[0].timestamp_seconds, 3),
        "duplicate_hashes": duplicates,
        "max_gap_seconds": max(gaps) if gaps else 0.0,
        "frames": [{"index": f.index, "timestamp_seconds": f.timestamp_seconds,
                    "ahash": f.ahash, "description": f.description} for f in norm],
    }


def analyze_video_integrity(
    metadata: Mapping[str, Any], frames: Sequence[VideoFrame | Mapping[str, Any]] | None = None
) -> dict[str, Any]:
    """Incongruenze tecniche tra metadati e frame forniti."""
    meta = analyze_video_metadata(metadata)
    indicators: list[str] = []
    if meta["software"]:
        indicators.append(f"software di elaborazione dichiarato: {meta['software']}")
    if meta["fps"] is not None and meta["fps"] > 240:
        indicators.append("fps insolitamente alto")
    if meta["duration_seconds"] > 0 and frames:
        info = extract_frame_info(frames)
        if info["last_timestamp"] > meta["duration_seconds"] + 1:
            indicators.append("frame oltre la durata dichiarata")
        if info["duplicate_hashes"]:
            indicators.append(f"{info['duplicate_hashes']} frame con hash duplicato")
        if info["max_gap_seconds"] > 10:
            indicators.append("intervallo anomalo tra frame consecutivi")
    created = str(metadata.get("created_at") or "")
    modified = str(metadata.get("modified_at") or "")
    if created and modified and modified < created:
        indicators.append("data di modifica precedente alla creazione")
    return {"indicators": indicators, "indicator_count": len(indicators),
            "risk": "alto" if len(indicators) >= 3 else "medio" if indicators else "basso",
            "metadata": meta}


def normalize_ocr_text(text: str, engine: str = "external") -> OCRResult:
    """Normalizza testo OCR fornito da un motore esterno.

    Non esegue OCR: riceve testo gia' estratto, lo pulisce (spazi,
    interruzioni di riga, caratteri di controllo) e lo restituisce con
    confidenza non nota (0.0) se non fornita altrove. Usare
    :func:`validate_ocr_result` per il controllo di qualita'.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text deve essere una stringa non vuota")
    if not isinstance(engine, str) or not engine.strip():
        raise ValueError("engine deve essere una stringa non vuota")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    if not cleaned:
        raise ValueError("il testo OCR normalizzato e' vuoto")
    return OCRResult(text=cleaned, engine=engine.strip(), confidence=0.0)


def validate_ocr_result(result: OCRResult | Mapping[str, Any], min_confidence: float = 0.5) -> dict[str, Any]:
    """Valida un risultato OCR fornito: confidenza, lunghezza, caratteri anomali."""
    if not 0.0 <= min_confidence <= 1.0:
        raise ValueError("min_confidence deve essere tra 0 e 1")
    if isinstance(result, Mapping):
        try:
            result = OCRResult(
                text=str(result.get("text", "")),
                engine=str(result.get("engine", "")),
                confidence=float(result.get("confidence", 0.0)),
                language=str(result.get("language", "") or ""),
                source=str(result.get("source", "") or ""),
            )
        except (TypeError, ValueError):
            raise ValueError("result non valido come OCRResult") from None
    if not isinstance(result, OCRResult):
        raise ValueError("result deve essere OCRResult o mapping")
    issues: list[str] = []
    if result.confidence < min_confidence:
        issues.append(f"confidenza {result.confidence:.2f} sotto la soglia {min_confidence}")
    if len(result.text) < 3:
        issues.append("testo troppo breve")
    weird = len(re.findall(r"[^\w\s.,;:!?()\-'\"/À-ÿ]", result.text))
    if weird and weird / max(1, len(result.text)) > 0.1:
        issues.append("alta proporzione di caratteri anomali (possibile OCR rumoroso)")
    words = result.text.split()
    if words and sum(1 for w in words if len(w) > 25) / len(words) > 0.2:
        issues.append("molte parole eccessivamente lunghe (possibile OCR rumoroso)")
    return {"valid": not issues, "issues": issues,
            "confidence": result.confidence, "engine": result.engine,
            "language": result.language or None, "char_count": len(result.text),
            "word_count": len(words)}
