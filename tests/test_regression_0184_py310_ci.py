"""Regressione 0.18.4: compatibilita' Python 3.10 in CI.

- Timestamp ISO con suffisso Z / offset compatti: fromisoformat li
  accetta solo da 3.11, il parsing deve funzionare anche su 3.10.
- Conteggio chiavi noto coerente tra wizard, doctor-live e config.
- Il python finto dei test install delega a sys.executable.
Nessun dato reale, nessuna rete.
"""

import unittest
from datetime import timezone
from pathlib import Path

from osintr.collection.web import _parse_datetime
from osintr.config import ACTIVE_CONFIG_KEYS, CONFIG_KEYS
from osintr.doctor_live import SOURCE_CATALOG
from osintr.domain.timeparse import parse_iso_datetime
from osintr.geospatial.crosscheck import _parse_timestamp as crosscheck_ts
from osintr.geospatial.geotags import _parse_timestamp as geotag_ts
from osintr.geospatial.movement import PositionRecord

ROOT = Path(__file__).resolve().parent.parent
Z = "2026-12-10T10:00:00Z"


class Regression0184Py310Ci(unittest.TestCase):
    def test_parse_iso_z_e_offset_compatti(self):
        self.assertEqual(parse_iso_datetime(Z).tzinfo, timezone.utc)
        self.assertEqual(parse_iso_datetime("2026-12-10T10:00:00z").hour, 10)
        self.assertEqual(
            parse_iso_datetime("2026-12-10T12:00:00+0200").utcoffset().total_seconds(),
            7200,
        )
        self.assertEqual(
            parse_iso_datetime("2026-12-10T12:00:00+02").utcoffset().total_seconds(),
            7200,
        )
        # Data pura e naive restano intatte.
        self.assertIsNone(parse_iso_datetime("2026-12-10").tzinfo)
        self.assertIsNone(parse_iso_datetime("2026-12-10T10:00:00").tzinfo)

    def test_timestamp_z_nei_moduli_geospatial_e_collection(self):
        self.assertEqual(geotag_ts(Z).tzinfo, timezone.utc)
        self.assertEqual(crosscheck_ts(Z).tzinfo, timezone.utc)
        self.assertEqual(_parse_datetime(Z, "inizio").tzinfo, timezone.utc)
        record = PositionRecord.from_dict(
            {"timestamp": Z, "latitude": 38.25, "longitude": -0.52}
        )
        self.assertEqual(record.timestamp.tzinfo, timezone.utc)

    def test_conteggio_chiavi_note_coerente(self):
        names = [name for name, _desc, _url in CONFIG_KEYS]
        self.assertEqual(len(names), 24)
        self.assertEqual(len(set(names)), 24)
        self.assertEqual(len(ACTIVE_CONFIG_KEYS), 23)
        catalog_keys = {s.key_env for s in SOURCE_CATALOG if s.key_env}
        self.assertEqual(catalog_keys, set(names))

    def test_fake_python_delega_a_sys_executable(self):
        text = (ROOT / "tests" / "test_install.py").read_text(encoding="utf-8")
        self.assertNotIn("REAL=/usr/bin/python3", text)
        self.assertIn("sys.executable", text)
        self.assertIn('"PYTHONNOUSERSITE": "1"', text)


if __name__ == "__main__":
    unittest.main()
