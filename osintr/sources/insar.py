"""InSAR: deformazione del suolo da Sentinel-1 (EGMS + ASF HyP3).

Due vie reali, entrambe senza elaborazione locale pesante (iSH ok):

1. EGMS (Copernicus Land, European Ground Motion Service): prodotti
   Basic/Calibrated (LOS) e Ortho (verticale + est-ovest, griglia 100 m),
   aggiornamento annuale, copertura Europa. Verificato il 13/12/2026:
   l'Explorer https://egms.land.copernicus.eu/ e' pubblico per la
   consultazione, ma il download dei dati richiede autenticazione
   EU Login e, via API, una service key CLMS (file JSON con chiave
   privata, firma JWT RS256). Non esiste un'API pubblica puntuale
   senza account: questo modulo NON finge dati. Fornisce link
   Explorer sulle coordinate, tile Ortho 100 km (EPSG:3035) da
   scaricare, istruzioni service key e, soprattutto, l'analisi del
   CSV EGMS gia' scaricato dall'utente (L2A/L2B punti di misura o
   L3 celle): punti vicini, velocita' mm/anno, serie temporale.

2. ASF HyP3 (NASA): InSAR on-demand Sentinel-1, calcolo in cloud.
   Verificato il 13/12/2026: API https://hyp3-api.asf.alaska.edu/
   raggiungibile, /user e /jobs rispondono 401 senza token Earthdata.
   HyP3 Basic: account Earthdata Login gratuito, 8.000 crediti/mese,
   prodotti conservati 14 giorni, job pubblicamente visibili.
   Credenziali SOLO da ambiente (EARTHDATA_USERNAME /
   EARTHDATA_PASSWORD, come Copernicus): mai in chat, mai in archivio.
   Invio job solo con flag esplicito dell'utente.

Limiti onesti: la velocita' LOS e' lungo la linea di vista del
satellite, non verticale pura (Ortho verticale e' derivata da due
geometrie); vegetazione, acqua e superfici che cambiano decorrelano
(nessun punto != suolo stabile, e' assenza di misura); un movimento
misurato non prova da solo un danno a un edificio ne' la causa.
"""

from __future__ import annotations

import base64
import csv
import json
import math
import os
import re
import statistics
from dataclasses import dataclass, field
from typing import Any, Mapping

from ..ports.http import HttpClient
from ._common import (
    SourceResult,
    error_result,
    http_failure,
    ok_result,
    parse_json,
    skipped_result,
)

SOURCE_ID = "insar"
EGMS_EXPLORER = "https://egms.land.copernicus.eu/"
HYP3_API = "https://hyp3-api.asf.alaska.edu"
EARTHDATA_TOKEN_URL = (
    "https://urs.earthdata.nasa.gov/api/users/find_or_create_token"
)
MAX_POINTS = 50
_DATE_COL = re.compile(r"^(\d{4})-?(\d{2})-?(\d{2})$")

LIMITS_IT = (
    "Velocita' LOS = lungo la linea di vista del satellite, non "
    "verticale pura; Ortho verticale/est-ovest e' derivata da due "
    "geometrie. Vegetazione, acqua e superfici mutevoli decorrelano: "
    "nessun punto vicino significa assenza di misura, non suolo "
    "stabile. Il movimento misurato non prova da solo un danno a un "
    "edificio ne' la sua causa: serve interpretazione tecnica."
)


# ---------------------------------------------------------------------------
# EPSG:3035 (LAEA Europa) e tile EGMS Ortho 100 km
# ---------------------------------------------------------------------------

def laea_epsg3035(lat: float, lon: float) -> tuple[float, float]:
    """Coordinate EPSG:3035 (ETRS89-LAEA) da lat/lon WGS84, in metri.

    Formule ellissoidali LAEA (GRS80, lat0=52, lon0=10,
    x0=4321000, y0=3210000), solo stdlib.
    """
    a = 6378137.0
    f = 1.0 / 298.257222101
    e2 = f * (2.0 - f)
    e = math.sqrt(e2)
    lat0 = math.radians(52.0)
    lon0 = math.radians(10.0)
    x0, y0 = 4321000.0, 3210000.0

    def q(phi: float) -> float:
        s = math.sin(phi)
        return (1.0 - e2) * (
            s / (1.0 - e2 * s * s)
            - (1.0 / (2.0 * e))
            * math.log((1.0 - e * s) / (1.0 + e * s))
        )

    qp = q(math.pi / 2.0)
    beta = math.asin(q(math.radians(lat)) / qp)
    beta0 = math.asin(q(lat0) / qp)
    rq = a * math.sqrt(qp / 2.0)
    dlon = math.radians(lon) - lon0
    denom = 1.0 + math.sin(beta0) * math.sin(beta) + math.cos(
        beta0
    ) * math.cos(beta) * math.cos(dlon)
    k = math.sqrt(2.0 / denom)
    x = x0 + rq * k * math.cos(beta) * math.sin(dlon)
    y = y0 + rq * k * (
        math.cos(beta0) * math.sin(beta)
        - math.sin(beta0) * math.cos(beta) * math.cos(dlon)
    )
    return x, y


def egms_tile(lat: float, lon: float) -> dict[str, Any]:
    """Tile Ortho L3 100 km che contiene le coordinate (nome E..N..)."""
    x, y = laea_epsg3035(lat, lon)
    east = int(x // 100_000)
    north = int(y // 100_000)
    return {
        "tile": f"E{east}N{north}",
        "epsg3035_x": round(x, 1),
        "epsg3035_y": round(y, 1),
        "componenti": ["U (verticale)", "E (est-ovest)"],
        "griglia_m": 100,
        "nome_file_esempio": (
            f"EGMS_L3_E{east}N{north}_100km_U_<release>_1.zip"
        ),
    }


def egms_explorer_url(lat: float, lon: float) -> str:
    return f"{EGMS_EXPLORER}?lat={lat:.6f}&lon={lon:.6f}"


def _haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371008.8
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))


def _float(value: Any) -> float | None:
    try:
        out = float(str(value).replace(",", "."))
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


# ---------------------------------------------------------------------------
# EGMS: analisi CSV scaricato (L2A/L2B punti, L3 celle)
# ---------------------------------------------------------------------------

def parse_egms_csv(
    path: str,
    lat: float,
    lon: float,
    radius_m: float = 500.0,
    max_points: int = MAX_POINTS,
) -> SourceResult[dict[str, Any]]:
    """Punti EGMS entro il raggio da un CSV scaricato dall'Explorer/API.

    Colonne attese (formato EGMS): latitude, longitude, mean_velocity
    (mm/anno), temporal_coherence, rmse_ts e una colonna per data di
    acquisizione con spostamento in mm. Lettura in streaming: i CSV
    L2 possono pesare centinaia di MB, qui resta solo il vicinato.
    """
    if not os.path.exists(path):
        return error_result(SOURCE_ID, f"file EGMS non trovato: {path}")
    points: list[dict[str, Any]] = []
    scanned = 0
    try:
        with open(path, newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            fields = [f.strip() for f in (reader.fieldnames or [])]
            lower = {f.lower(): f for f in fields}
            lat_col = lower.get("latitude") or lower.get("lat")
            lon_col = lower.get("longitude") or lower.get("lon")
            vel_col = lower.get("mean_velocity") or lower.get("velocity")
            if not lat_col or not lon_col or not vel_col:
                return error_result(
                    SOURCE_ID,
                    "CSV non riconosciuto come EGMS: servono colonne "
                    "latitude, longitude, mean_velocity (trovate: "
                    + ", ".join(fields[:12])
                    + ")",
                )
            date_cols = [f for f in fields if _DATE_COL.match(f.strip())]
            coh_col = lower.get("temporal_coherence")
            rmse_col = lower.get("rmse_ts")
            pid_col = lower.get("pid") or lower.get("point_id")
            for row in reader:
                scanned += 1
                plat = _float(row.get(lat_col))
                plon = _float(row.get(lon_col))
                vel = _float(row.get(vel_col))
                if plat is None or plon is None or vel is None:
                    continue
                dist = _haversine_m(lat, lon, plat, plon)
                if dist > radius_m:
                    continue
                point: dict[str, Any] = {
                    "pid": row.get(pid_col) if pid_col else None,
                    "latitude": plat,
                    "longitude": plon,
                    "distanza_m": round(dist, 1),
                    "velocita_mm_anno": vel,
                }
                if coh_col:
                    point["coerenza_temporale"] = _float(row.get(coh_col))
                if rmse_col:
                    point["rmse_serie_mm"] = _float(row.get(rmse_col))
                points.append((dist, point, row))
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        return error_result(
            SOURCE_ID, f"impossibile leggere il CSV EGMS: {exc}"
        )
    points.sort(key=lambda item: item[0])
    kept = points[:max_points]
    velocities = [p[1]["velocita_mm_anno"] for p in kept]
    series: list[dict[str, Any]] = []
    if kept and date_cols:
        row = kept[0][2]
        for col in date_cols:
            m = _DATE_COL.match(col.strip())
            value = _float(row.get(col))
            if m and value is not None:
                series.append(
                    {
                        "data": f"{m.group(1)}-{m.group(2)}-{m.group(3)}",
                        "spostamento_mm": value,
                    }
                )
    data: dict[str, Any] = {
        "fonte": "EGMS (Copernicus Land) CSV locale",
        "file": os.path.basename(path),
        "righe_scansionate": scanned,
        "coordinate": {"lat": lat, "lon": lon},
        "raggio_m": radius_m,
        "punti_nel_raggio": len(points),
        "punti": [p[1] for p in kept],
        "serie_temporale_punto_piu_vicino": series,
        "_note": LIMITS_IT,
    }
    if velocities:
        data["statistiche_velocita_mm_anno"] = {
            "media": round(statistics.fmean(velocities), 2),
            "mediana": round(statistics.median(velocities), 2),
            "minima_piu_subsidenza": min(velocities),
            "massima_piu_sollevamento": max(velocities),
            "lettura": (
                "negativa = suolo che scende, positiva = che sale "
                "(componente del prodotto scaricato: LOS per "
                "Basic/Calibrated, verticale/est-ovest per Ortho)"
            ),
        }
    else:
        data["esito"] = (
            "nessun punto di misura nel raggio: assenza di misura "
            "(decorrelazione: vegetazione/acqua/superfici mutevoli), "
            "non prova di suolo stabile; prova raggio piu' ampio"
        )
    return ok_result(SOURCE_ID, data)


def egms_setup_status(
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Stato service key CLMS senza mai leggere la chiave privata."""
    env = environ if environ is not None else os.environ
    candidates = [
        env.get("EGMS_SERVICE_KEY_FILE"),
        os.path.expanduser("~/.osintr/clms-service-key.json"),
    ]
    found = next((c for c in candidates if c and os.path.exists(c)), None)
    return {
        "service_key_presente": bool(found),
        "service_key_path": found,
        "istruzioni": (
            "Download EGMS: account EU Login gratuito su "
            "land.copernicus.eu, profilo -> API Tokens -> Create new "
            "token, salva il JSON come ~/.osintr/clms-service-key.json "
            "(mai in chat, mai in git). In alternativa scarica il CSV "
            "dall'EGMS Explorer e analizzalo con --egms-csv. "
            "Licenza: accesso libero e gratuito Copernicus, citare "
            "la fonte EGMS/CLMS."
        ),
    }


# ---------------------------------------------------------------------------
# ASF HyP3: InSAR on-demand (Earthdata, solo con flag esplicito)
# ---------------------------------------------------------------------------

@dataclass
class Hyp3Config:
    username: str | None = None
    password: str | None = None
    api_url: str = HYP3_API

    @classmethod
    def from_env(
        cls, environ: Mapping[str, str] | None = None
    ) -> "Hyp3Config":
        env = environ if environ is not None else os.environ
        return cls(
            username=env.get("EARTHDATA_USERNAME") or None,
            password=env.get("EARTHDATA_PASSWORD") or None,
        )

    @property
    def configured(self) -> bool:
        return bool(self.username and self.password)


HYP3_SETUP_IT = (
    "HyP3 richiede un account NASA Earthdata Login gratuito "
    "(urs.earthdata.nasa.gov). Imposta le credenziali SOLO in "
    "ambiente, mai in chat: EARTHDATA_USERNAME e "
    "EARTHDATA_PASSWORD. HyP3 Basic: 8.000 crediti/mese gratuiti, "
    "prodotti conservati 14 giorni, job pubblicamente visibili "
    "(niente dati sensibili nel nome job)."
)


@dataclass
class Hyp3Source:
    http: HttpClient
    config: Hyp3Config = field(default_factory=Hyp3Config)
    _token: str | None = field(default=None, repr=False)

    def _skipped(self) -> SourceResult[dict[str, Any]]:
        return skipped_result(
            SOURCE_ID,
            "HyP3 dormiente: credenziali Earthdata non configurate. "
            + HYP3_SETUP_IT,
        )

    def _auth_token(self) -> str | None:
        if self._token:
            return self._token
        basic = base64.b64encode(
            f"{self.config.username}:{self.config.password}".encode()
        ).decode()
        response = self.http.post(
            EARTHDATA_TOKEN_URL,
            b"",
            {"Authorization": f"Basic {basic}", "Accept": "application/json"},
        )
        if not (200 <= int(getattr(response, "status", 0) or 0) < 300):
            return None
        try:
            payload = parse_json(response)
        except ValueError:
            return None
        if isinstance(payload, Mapping):
            token = payload.get("access_token")
            if isinstance(token, str) and token:
                self._token = token
                return token
        return None

    def _call(
        self, method: str, path: str, payload: Any = None
    ) -> SourceResult[dict[str, Any]]:
        if not self.config.configured:
            return self._skipped()
        token = self._auth_token()
        if not token:
            return error_result(
                SOURCE_ID,
                "autenticazione Earthdata fallita: controlla "
                "EARTHDATA_USERNAME/EARTHDATA_PASSWORD (account "
                "gratuito su urs.earthdata.nasa.gov)",
            )
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        url = f"{self.config.api_url}{path}"
        if method == "POST":
            headers["Content-Type"] = "application/json"
            response = self.http.post(
                url, json.dumps(payload or {}).encode(), headers
            )
        else:
            response = self.http.get(url, headers)
        failure = http_failure(SOURCE_ID, response)
        if failure is not None:
            return failure
        try:
            data = parse_json(response)
        except ValueError as exc:
            return error_result(SOURCE_ID, str(exc))
        return ok_result(
            SOURCE_ID, data if isinstance(data, dict) else {"risposta": data}
        )

    def user(self) -> SourceResult[dict[str, Any]]:
        """Utente e crediti residui HyP3 Basic."""
        result = self._call("GET", "/user")
        if result.ok and result.data is not None:
            result.data["_note"] = (
                "HyP3 Basic: 8.000 crediti/mese gratuiti; i job sono "
                "pubblicamente visibili."
            )
        return result

    def submit_insar(
        self, granules: list[str], name: str = "osintr-insar"
    ) -> SourceResult[dict[str, Any]]:
        """Invia un job INSAR_GAMMA su una coppia di granuli Sentinel-1.

        Chiamare SOLO con flag esplicito dell'utente: consuma crediti.
        """
        clean = [g.strip() for g in granules if g and g.strip()]
        if len(clean) != 2:
            return error_result(
                SOURCE_ID,
                "servono esattamente 2 granuli Sentinel-1 SLC "
                "(coppia interferometrica, stessa orbita relativa)",
            )
        payload = {
            "jobs": [
                {
                    "job_type": "INSAR_GAMMA",
                    "name": name[:50],
                    "job_parameters": {"granules": clean},
                }
            ]
        }
        return self._call("POST", "/jobs", payload)

    def job(self, job_id: str) -> SourceResult[dict[str, Any]]:
        """Stato di un job e link ai file quando pronto (14 giorni)."""
        jid = (job_id or "").strip()
        if not jid:
            return error_result(SOURCE_ID, "serve l'ID del job HyP3")
        return self._call("GET", f"/jobs/{jid}")


# ---------------------------------------------------------------------------
# Rapporto combinato per coordinate
# ---------------------------------------------------------------------------

def insar_report(
    lat: float,
    lon: float,
    *,
    radius_m: float = 500.0,
    source: str = "auto",
    egms_csv: str | None = None,
    http: HttpClient | None = None,
    environ: Mapping[str, str] | None = None,
    hyp3_submit: bool = False,
    granules: list[str] | None = None,
    hyp3_job_id: str | None = None,
) -> SourceResult[dict[str, Any]]:
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return error_result(
            SOURCE_ID, "coordinate non valide: lat -90..90, lon -180..180"
        )
    if radius_m <= 0 or radius_m > 50_000:
        return error_result(
            SOURCE_ID, "raggio non valido: da 1 a 50000 metri"
        )
    data: dict[str, Any] = {
        "coordinate": {"lat": lat, "lon": lon},
        "raggio_m": radius_m,
        "limiti": LIMITS_IT,
        "attribuzione": (
            "EGMS: Copernicus Land Monitoring Service / EEA; "
            "HyP3: ASF DAAC, NASA Earthdata"
        ),
    }
    if source in ("auto", "egms"):
        egms: dict[str, Any] = {
            "explorer_url": egms_explorer_url(lat, lon),
            "tile_ortho_100km": egms_tile(lat, lon),
            "setup": egms_setup_status(environ),
            "periodo": (
                "release annuali su finestre di 5 anni "
                "(es. 2020-2024); copertura Europa partecipante"
            ),
        }
        if egms_csv:
            parsed = parse_egms_csv(egms_csv, lat, lon, radius_m)
            if not parsed.ok:
                return parsed
            egms["analisi_csv"] = parsed.data
        else:
            egms["dati"] = (
                "nessun CSV fornito: apri l'Explorer sulle "
                "coordinate o scarica il tile/CSV (EU Login) e "
                "rilancia con --egms-csv <file>. Nessun dato "
                "inventato senza file o account."
            )
        data["egms"] = egms
    if source in ("auto", "hyp3"):
        config = Hyp3Config.from_env(environ)
        hyp3: dict[str, Any] = {
            "api": HYP3_API,
            "credenziali_configurate": config.configured,
            "setup": HYP3_SETUP_IT,
            "costi": (
                "HyP3 Basic gratuito: 8.000 crediti/mese, costo per "
                "job secondo tabella ASF; prodotti 14 giorni"
            ),
        }
        if http is not None and config.configured:
            client = Hyp3Source(http, config)
            if hyp3_job_id:
                job = client.job(hyp3_job_id)
                hyp3["job"] = job.data if job.ok else {
                    "errore": job.status.error
                }
            elif hyp3_submit:
                sent = client.submit_insar(granules or [])
                hyp3["invio"] = sent.data if sent.ok else {
                    "errore": sent.status.error
                }
            else:
                user = client.user()
                hyp3["utente_crediti"] = user.data if user.ok else {
                    "errore": user.status.error
                }
                hyp3["invio"] = (
                    "non inviato: serve --hyp3-submit con due "
                    "--granule Sentinel-1 SLC"
                )
        elif hyp3_submit or hyp3_job_id:
            hyp3["errore"] = (
                "credenziali Earthdata mancanti: " + HYP3_SETUP_IT
            )
        data["hyp3"] = hyp3
    return ok_result(SOURCE_ID, data)


def format_insar_text(data: Mapping[str, Any]) -> str:
    """Riassunto italiano leggibile del rapporto InSAR."""
    coord = data.get("coordinate") or {}
    lines = [
        "INSAR - DEFORMAZIONE DEL SUOLO (Sentinel-1)",
        f"Coordinate: {coord.get('lat')}, {coord.get('lon')} "
        f"(raggio {data.get('raggio_m')} m)",
    ]
    egms = data.get("egms") or {}
    if egms:
        tile = egms.get("tile_ortho_100km") or {}
        lines.append(
            f"EGMS Explorer: {egms.get('explorer_url')}"
        )
        lines.append(
            f"Tile Ortho 100 km: {tile.get('tile')} "
            f"(EPSG:3035 {tile.get('epsg3035_x')}, "
            f"{tile.get('epsg3035_y')})"
        )
        analysis = egms.get("analisi_csv") or {}
        if analysis:
            stats = analysis.get("statistiche_velocita_mm_anno") or {}
            lines.append(
                f"Punti EGMS nel raggio: "
                f"{analysis.get('punti_nel_raggio')} "
                f"(righe scansionate {analysis.get('righe_scansionate')})"
            )
            if stats:
                lines.append(
                    "Velocita' mm/anno: media "
                    f"{stats.get('media')}, mediana "
                    f"{stats.get('mediana')}, min "
                    f"{stats.get('minima_piu_subsidenza')}, max "
                    f"{stats.get('massima_piu_sollevamento')}"
                )
            if analysis.get("esito"):
                lines.append(str(analysis["esito"]))
            for point in (analysis.get("punti") or [])[:10]:
                lines.append(
                    f"  - {point.get('distanza_m')} m: "
                    f"{point.get('velocita_mm_anno')} mm/anno"
                    + (
                        f", coerenza {point.get('coerenza_temporale')}"
                        if point.get("coerenza_temporale") is not None
                        else ""
                    )
                )
            series = analysis.get("serie_temporale_punto_piu_vicino") or []
            if series:
                lines.append(
                    f"Serie temporale punto piu' vicino: "
                    f"{len(series)} acquisizioni, "
                    f"{series[0]['data']} .. {series[-1]['data']}, "
                    f"ultimo spostamento "
                    f"{series[-1]['spostamento_mm']} mm"
                )
        elif egms.get("dati"):
            lines.append(str(egms["dati"]))
    hyp3 = data.get("hyp3") or {}
    if hyp3:
        lines.append(
            "HyP3 (NASA ASF): credenziali Earthdata "
            + (
                "configurate"
                if hyp3.get("credenziali_configurate")
                else "non configurate (modulo dormiente)"
            )
            + f"; {hyp3.get('costi')}"
        )
        if hyp3.get("errore"):
            lines.append(str(hyp3["errore"]))
    lines.append(f"Limiti: {data.get('limiti')}")
    lines.append(f"Attribuzione: {data.get('attribuzione')}")
    return "\n".join(lines)


__all__ = [
    "EGMS_EXPLORER",
    "HYP3_API",
    "Hyp3Config",
    "Hyp3Source",
    "egms_explorer_url",
    "egms_setup_status",
    "egms_tile",
    "format_insar_text",
    "insar_report",
    "laea_epsg3035",
    "parse_egms_csv",
]
