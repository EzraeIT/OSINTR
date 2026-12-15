"""Verifica di contenuti multimediali (immagini, video, report).

Limite: verifica tecnica di contenuti, mai riconoscimento facciale
e mai attribuzione di identita' a persone.
"""

from .images import (
    MediaEvidence,
    MediaEvidenceManager,
    analyze_image_format,
    analyze_image_integrity,
    compare_images,
    image_ahash,
    image_sha256,
    prepare_reverse_image_search,
)
from .reports import generate_media_report, media_report_to_markdown
from .video import (
    OCRResult,
    VideoFrame,
    analyze_video_integrity,
    analyze_video_metadata,
    extract_frame_info,
    normalize_ocr_text,
    validate_ocr_result,
)

__all__ = [
    "MediaEvidence",
    "MediaEvidenceManager",
    "OCRResult",
    "VideoFrame",
    "analyze_image_format",
    "analyze_image_integrity",
    "analyze_video_integrity",
    "analyze_video_metadata",
    "compare_images",
    "extract_frame_info",
    "generate_media_report",
    "image_ahash",
    "image_sha256",
    "media_report_to_markdown",
    "normalize_ocr_text",
    "prepare_reverse_image_search",
    "validate_ocr_result",
]
