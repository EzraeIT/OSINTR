"""Test per osintr.timeline.engine. Solo stdlib, nessun network."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from osintr.timeline.engine import (
    TimelineEngine,
    TimelineEvent,
    analyze_intervals,
    analyze_temporal_conflicts,
    correlate_events,
    deduplicate_events,
    export_timeline_csv,
    export_timeline_json,
    export_timeline_markdown,
    normalize_timestamp,
    parse_event,
    validate_temporal_data,
    visualize_timeline_html,
    visualize_timeline_text,
)


def _event(event_id, ts, title="Evento", **kw):
    return TimelineEvent(event_id=event_id, timestamp=normalize_timestamp(ts),
                         title=title, **kw)


class TestNormalizeTimestamp(unittest.TestCase):
    def test_iso_z(self):
        dt = normalize_timestamp("2026-01-01T10:00:00Z")
        self.assertEqual(dt, datetime(2026, 1, 1, 10, tzinfo=timezone.utc))

    def test_epoch(self):
        self.assertEqual(normalize_timestamp(0), datetime(1970, 1, 1, tzinfo=timezone.utc))

    def test_naive_assumes_tz(self):
        dt = normalize_timestamp("2026-01-01 12:00:00", tz="Europe/Rome")
        self.assertEqual(dt.hour, 11)  # CET -> UTC

    def test_invalid_string(self):
        with self.assertRaises(ValueError):
            normalize_timestamp("ieri pomeriggio")

    def test_bad_timezone(self):
        with self.assertRaises(ValueError):
            normalize_timestamp("2026-01-01", tz="No/Where")

    def test_empty(self):
        with self.assertRaises(ValueError):
            normalize_timestamp("")


class TestParseEvent(unittest.TestCase):
    def test_parse(self):
        ev = parse_event({"event_id": "e1", "timestamp": "2026-01-01T10:00:00Z",
                          "title": "Login", "source": "log"})
        self.assertEqual(ev.event_id, "e1")

    def test_missing_title(self):
        with self.assertRaises(ValueError):
            parse_event({"event_id": "e1", "timestamp": "2026-01-01"})

    def test_missing_timestamp(self):
        with self.assertRaises(ValueError):
            parse_event({"event_id": "e1", "title": "x"})

    def test_naive_timestamp_rejected_in_event(self):
        with self.assertRaises(ValueError):
            TimelineEvent(event_id="e1", timestamp=datetime(2026, 1, 1), title="x")


class TestDedupCorrelate(unittest.TestCase):
    def test_dedup_window(self):
        events = [_event("a", "2026-01-01T10:00:00Z", source="s"),
                  _event("b", "2026-01-01T10:00:30Z", source="s"),
                  _event("c", "2026-01-01T12:00:00Z", source="s")]
        self.assertEqual(len(deduplicate_events(events, window_seconds=60)), 2)

    def test_dedup_negative_window(self):
        with self.assertRaises(ValueError):
            deduplicate_events([], window_seconds=-1)

    def test_correlate_groups(self):
        events = [_event("a", "2026-01-01T10:00:00Z", references=("r1",)),
                  _event("b", "2026-01-01T10:30:00Z", references=("r1",)),
                  _event("c", "2026-01-03T10:00:00Z")]
        clusters = correlate_events(events, window_seconds=3600)
        self.assertEqual(len(clusters), 2)
        self.assertEqual(clusters[0]["size"], 2)

    def test_correlate_bad_window(self):
        with self.assertRaises(ValueError):
            correlate_events([], window_seconds=0)


class TestConflictsIntervalsValidation(unittest.TestCase):
    def test_conflict_same_title_different_time(self):
        events = [_event("a", "2026-01-01T10:00:00Z", source="s1"),
                  _event("b", "2026-01-02T10:00:00Z", source="s2")]
        conflicts = analyze_temporal_conflicts(events)
        self.assertEqual(len(conflicts), 1)

    def test_no_conflict_same_time(self):
        events = [_event("a", "2026-01-01T10:00:00Z"), _event("b", "2026-01-01T10:00:00Z", title="Altro")]
        self.assertEqual(analyze_temporal_conflicts(events), [])

    def test_intervals(self):
        events = [_event("a", "2026-01-01T10:00:00Z"), _event("b", "2026-01-01T11:00:00Z"),
                  _event("c", "2026-01-01T13:00:00Z")]
        out = analyze_intervals(events)
        self.assertEqual(out["total_seconds"], 10800)
        self.assertEqual(out["max_gap_seconds"], 7200)

    def test_intervals_too_few(self):
        with self.assertRaises(ValueError):
            analyze_intervals([_event("a", "2026-01-01T10:00:00Z")])

    def test_validate_duplicate_id(self):
        out = validate_temporal_data([_event("a", "2026-01-01T10:00:00Z"),
                                      _event("a", "2026-01-02T10:00:00Z")])
        self.assertFalse(out["valid"])

    def test_validate_future(self):
        out = validate_temporal_data([_event("a", "2999-01-01T10:00:00Z", source="s")])
        self.assertFalse(out["valid"])


class TestEngineAndExport(unittest.TestCase):
    def test_engine_sorted_and_filter(self):
        eng = TimelineEngine([_event("b", "2026-01-02T10:00:00Z", kind="login"),
                              _event("a", "2026-01-01T10:00:00Z", kind="login")])
        self.assertEqual([e.event_id for e in eng.sorted_events()], ["a", "b"])
        self.assertEqual(len(eng.filter_by_kind("login")), 2)
        self.assertEqual(len(eng.filter_by_range("2026-01-01", "2026-01-01T23:59:59Z")), 1)

    def test_engine_bad_range(self):
        eng = TimelineEngine()
        with self.assertRaises(ValueError):
            eng.filter_by_range("2026-01-02", "2026-01-01")

    def test_export_json_csv_markdown(self):
        events = [_event("a", "2026-01-01T10:00:00Z", source="s")]
        self.assertEqual(json.loads(export_timeline_json(events))[0]["event_id"], "a")
        self.assertIn("event_id,timestamp", export_timeline_csv(events))
        self.assertIn("# Timeline", export_timeline_markdown(events))

    def test_visualize(self):
        events = [_event("a", "2026-01-01T10:00:00Z")]
        self.assertIn("2026-01-01", visualize_timeline_text(events))
        self.assertIn("<html", visualize_timeline_html(events))

    def test_visualize_empty(self):
        with self.assertRaises(ValueError):
            visualize_timeline_text([])


if __name__ == "__main__":
    unittest.main()
