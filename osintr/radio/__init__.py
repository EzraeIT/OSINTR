"""Radio: validazione e analisi di dataset pubblici di celle e Wi-Fi.

LIMITE FONDAMENTALE: i database di antenne e le geometrie di copertura NON
consentono di ricavare la posizione reale di un telefono privato. I moduli
di validazione/analisi (cell.py, wifi.py) NON fanno tracking e NON
localizzano dispositivi o persone. La stima di posizione è consentita
SOLO nel modulo separato ``triangulation.py``, solo su dati in possesso
legittimo, con autorizzazione esplicita, riferimento al caso e
provenienza documentata, e produce solo una stima di zona con
incertezza — mai una posizione esatta. Vedere LIMITS.md, punto 2-bis.
"""

from .cell import (
    CellRecord,
    CellValidation,
    CoverageStats,
    DatasetComparison,
    QualityScore,
    analyze_coverage,
    analyze_radio_metadata,
    compare_datasets,
    export_csv,
    export_geojson,
    export_json,
    lookup_mcc_country,
    lookup_mnc_operator,
    lookup_operator,
    render_geojson,
    score_data_quality,
    validate_cid,
    validate_coordinates,
    validate_cell_record,
    validate_lac,
    validate_mcc,
    validate_mnc,
    validate_tac,
)
from .triangulation import (
    PositionEstimate,
    TowerObservation,
    coverage_radius_km,
    estimate_position,
    rssi_weight,
)
from .wifi import (
    RadioCorrelation,
    TerritorialContext,
    WifiAnalysis,
    WifiRecord,
    analyze_wifi_dataset,
    channel_distribution,
    correlate_radio,
    security_summary,
    validate_bssid,
    validate_channel,
    validate_security,
    validate_ssid,
    validate_wifi_record,
)

__all__ = [
    "CellRecord",
    "CellValidation",
    "CoverageStats",
    "DatasetComparison",
    "QualityScore",
    "RadioCorrelation",
    "TerritorialContext",
    "WifiAnalysis",
    "WifiRecord",
    "analyze_coverage",
    "analyze_radio_metadata",
    "analyze_wifi_dataset",
    "channel_distribution",
    "compare_datasets",
    "correlate_radio",
    "export_csv",
    "export_geojson",
    "export_json",
    "lookup_mcc_country",
    "lookup_mnc_operator",
    "lookup_operator",
    "render_geojson",
    "score_data_quality",
    "security_summary",
    "validate_bssid",
    "validate_channel",
    "validate_cid",
    "validate_coordinates",
    "PositionEstimate",
    "TowerObservation",
    "coverage_radius_km",
    "estimate_position",
    "rssi_weight",
    "validate_cell_record",
    "validate_lac",
    "validate_mcc",
    "validate_mnc",
    "validate_security",
    "validate_ssid",
    "validate_tac",
    "validate_wifi_record",
]
