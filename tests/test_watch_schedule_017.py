"""v0.17 parte B: watch schedulabile locale (piano cron/launchd/iSH).

Nessun daemon, nessuna installazione, nessun invio: solo generazione
di piano/comandi e riepilogo dagli avvisi/diff esistenti. Offline.
"""

import plistlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from osintr.analysis.watch import diff_states
from osintr.analysis.watch_alerts import build_watch_alert, save_watch_alert
from osintr.analysis.watch_schedule import (
    build_watch_plan,
    next_runs,
    render_launchd_plist,
    render_watch_plan,
    render_watch_summary,
    summarize_watch_changes,
)


class BuildPlanTests(unittest.TestCase):
    def test_daily_plan_cron_and_argv(self):
        plan = build_watch_plan(
            ["esempio.com", "altro.com"], case_ref="CASO-1", time="08:41"
        )
        self.assertEqual(plan["interval"]["kind"], "daily")
        self.assertFalse(plan["invio_automatico"])
        self.assertFalse(plan["daemon"])
        self.assertFalse(plan["installazione_automatica"])
        first, second = plan["entries"]
        self.assertEqual(
            first["argv"],
            ["osintr", "esempio.com", "--watch-check", "--watch-alerts",
             "--case-ref", "CASO-1"],
        )
        self.assertTrue(first["cron"].startswith("41 8 * * * osintr esempio.com"))
        # Target sfalsati di 5 minuti: niente scansioni in parallelo.
        self.assertEqual(second["time"], "08:46")
        self.assertIn("$HOME/.osintr/watch.log", first["cron"])
        self.assertNotIn("'~/", first["cron"])  # ~ quotato non si espanderebbe

    def test_intervals_hourly_weekly_every_hours(self):
        hourly = build_watch_plan("a.com", interval="hourly", time="08:41")
        self.assertTrue(hourly["cron_lines"][0].startswith("41 * * * *"))
        weekly = build_watch_plan("a.com", interval="weekly", weekday=1, time="09:00")
        self.assertTrue(weekly["cron_lines"][0].startswith("0 9 * * 1"))
        self.assertEqual(
            weekly["entries"][0]["launchd_plist"]["StartCalendarInterval"],
            {"Weekday": 1, "Hour": 9, "Minute": 0},
        )
        every = build_watch_plan("a.com", interval=6, time="08:15")
        self.assertTrue(every["cron_lines"][0].startswith("15 */6 * * *"))
        self.assertEqual(
            every["entries"][0]["launchd_plist"]["StartInterval"], 6 * 3600
        )
        odd = build_watch_plan("a.com", interval=5)
        self.assertTrue(any("mezzanotte" in n for n in odd["notes"]))

    def test_no_alerts_no_case_and_extra_args(self):
        plan = build_watch_plan(
            "a.com", alerts=False, extra_args=["--fast"], log_path=""
        )
        entry = plan["entries"][0]
        self.assertEqual(entry["argv"], ["osintr", "a.com", "--watch-check", "--fast"])
        self.assertNotIn(">>", entry["cron"])
        self.assertNotIn("StandardOutPath", entry["launchd_plist"])

    def test_shell_quoting_of_target_with_spaces_and_metachars(self):
        plan = build_watch_plan(["Mario Rossi; rm -rf /"], log_path="")
        entry = plan["entries"][0]
        self.assertEqual(entry["argv"][1], "Mario Rossi; rm -rf /")
        self.assertIn("'Mario Rossi; rm -rf /'", entry["command"])
        self.assertNotIn("; rm", entry["command"].replace("'Mario Rossi; rm -rf /'", ""))

    def test_invalid_inputs_rejected_in_italian(self):
        with self.assertRaisesRegex(ValueError, "almeno un target"):
            build_watch_plan([])
        with self.assertRaisesRegex(ValueError, "controllo/newline"):
            build_watch_plan(["a.com\n* * * * * evil"])
        with self.assertRaisesRegex(ValueError, "orario watch non valido"):
            build_watch_plan("a.com", time="25:99")
        with self.assertRaisesRegex(ValueError, "intervallo watch non riconosciuto"):
            build_watch_plan("a.com", interval="ogni tanto")
        with self.assertRaisesRegex(ValueError, "fuori range"):
            build_watch_plan("a.com", interval=999)
        with self.assertRaisesRegex(ValueError, "weekday fuori range"):
            build_watch_plan("a.com", interval="weekly", weekday=9)
        with self.assertRaisesRegex(ValueError, "comando watch non valido"):
            build_watch_plan("a.com", command="osintr; evil")

    def test_launchd_plist_roundtrip_and_unique_labels(self):
        plan = build_watch_plan(["a.com", "a-com.example"])
        labels = [e["launchd_label"] for e in plan["entries"]]
        self.assertEqual(len(set(labels)), 2)
        xml = render_launchd_plist(plan)
        parsed = plistlib.loads(xml.encode("utf-8"))
        self.assertEqual(parsed["Label"], labels[0])
        self.assertFalse(parsed["RunAtLoad"])
        self.assertEqual(parsed["ProgramArguments"][:2], ["osintr", "a.com"])
        self.assertTrue(Path(parsed["StandardOutPath"]).is_absolute())

    def test_ish_instructions_honest_no_background(self):
        plan = build_watch_plan("a.com")
        self.assertFalse(plan["ish"]["schedulabile_in_background"])
        text = render_watch_plan(plan, platform="ish")
        self.assertIn("non c'e' cron in background", text)
        self.assertIn("osintr a.com --watch-check", text)
        full = render_watch_plan(plan)
        for needle in ("crontab -e", "launchctl bootstrap", "iSH-AOK",
                       "nessun invio automatico"):
            self.assertIn(needle, full)
        with self.assertRaisesRegex(ValueError, "platform non riconosciuta"):
            render_watch_plan(plan, platform="windows")

    def test_next_runs_daily_weekly_hourly(self):
        start = datetime(2026, 12, 14, 9, 0, tzinfo=timezone.utc)  # lunedi'
        daily = build_watch_plan("a.com", time="08:41")
        self.assertEqual(
            next_runs(daily, from_dt=start, count=2),
            ["2026-12-15T08:41:00+00:00", "2026-12-16T08:41:00+00:00"],
        )
        hourly = build_watch_plan("a.com", interval="hourly", time="08:41")
        self.assertEqual(
            next_runs(hourly, from_dt=start, count=1),
            ["2026-12-14T09:41:00+00:00"],
        )
        weekly = build_watch_plan("a.com", interval="weekly", weekday=1, time="08:41")
        self.assertEqual(
            next_runs(weekly, from_dt=start, count=1),
            ["2026-12-21T08:41:00+00:00"],
        )


def _diff(target="a.com", verdict=("DA VERIFICARE", 20), new=("SOSPETTO", 42)):
    old = {"target": target, "scanned_at": "2026-12-12T08:00:00+00:00",
           "verdict": verdict[0], "score": verdict[1], "finding_codes": [],
           "subdomains": ["www.a.com"]}
    new_state = {"target": target, "scanned_at": "2026-12-13T08:00:00+00:00",
                 "verdict": new[0], "score": new[1],
                 "finding_codes": ["WEB_ENV_EXPOSED"],
                 "subdomains": ["www.a.com", "dev.a.com"]}
    return diff_states(old, new_state)


class SummaryTests(unittest.TestCase):
    def test_summary_from_alerts_and_diffs(self):
        alert = build_watch_alert(_diff(), case_ref="CASO-1",
                                  created_at="2026-12-13T08:05:00+00:00")
        unchanged = diff_states(
            {"target": "b.com", "verdict": "PULITO", "score": 0},
            {"target": "b.com", "verdict": "PULITO", "score": 0},
        )
        summary = summarize_watch_changes([alert], diffs=[unchanged])
        self.assertEqual(summary["alert_count"], 1)
        self.assertEqual(summary["unacknowledged_count"], 1)
        self.assertEqual(summary["unchanged_diffs"], 1)
        self.assertGreaterEqual(summary["by_severity"]["alta"], 2)
        self.assertEqual(summary["by_target"]["a.com"], summary["change_count"])
        self.assertFalse(summary["invio_automatico"])
        # Ordine: severita' alta prima.
        self.assertEqual(summary["changes"][0]["severita"], "alta")
        text = render_watch_summary(summary)
        self.assertIn("RIEPILOGO WATCH LOCALE", text)
        self.assertIn("[alta] a.com", text)

    def test_summary_filters_case_target_since_ack(self):
        alerts = [
            build_watch_alert(_diff("a.com"), case_ref="CASO-1",
                              created_at="2026-12-13T08:05:00+00:00"),
            build_watch_alert(_diff("b.com"), case_ref="CASO-2",
                              created_at="2026-12-10T08:05:00+00:00"),
        ]
        alerts[1]["acknowledged"] = True
        alerts[1]["stato"] = "confermato"
        self.assertEqual(
            summarize_watch_changes(alerts, case_ref="CASO-1")["alert_count"], 1
        )
        self.assertEqual(
            summarize_watch_changes(alerts, target="b.com")["alert_count"], 1
        )
        self.assertEqual(
            summarize_watch_changes(
                alerts, since="2026-12-12T00:00:00+00:00"
            )["alert_count"],
            1,
        )
        self.assertEqual(
            summarize_watch_changes(alerts, only_unacknowledged=True)["alert_count"],
            1,
        )

    def test_summary_reads_local_registry_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "watch_alerts.jsonl"
            save_watch_alert(build_watch_alert(_diff(), case_ref="CASO-1"), path)
            summary = summarize_watch_changes(alerts_path=path)
            self.assertEqual(summary["alert_count"], 1)
            empty = summarize_watch_changes(alerts_path=Path(tmp) / "assente.jsonl")
            self.assertEqual(empty["change_count"], 0)
            self.assertIn("nessun cambiamento", render_watch_summary(empty))


if __name__ == "__main__":
    unittest.main()
