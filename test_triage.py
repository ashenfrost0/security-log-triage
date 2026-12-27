import json
from pathlib import Path
import unittest

from triage import Rules, detect, load_events


def event(event_id, timestamp, outcome="failure", account="operator"):
    return json.dumps({
        "event_id": event_id, "timestamp": timestamp, "source_ip": "192.0.2.1",
        "account": account, "outcome": outcome,
    })


class TriageTests(unittest.TestCase):
    def test_example_has_evidence_for_each_detector(self):
        with (Path(__file__).parent / "examples/auth-events.jsonl").open(encoding="utf-8") as source:
            report = detect(load_events(source))
        self.assertEqual(report["events_analyzed"], 12)
        self.assertEqual(report["alert_counts"], {
            "multiple_accounts": 1, "repeated_failures": 1, "success_after_failures": 1,
        })
        self.assertIn("e06", next(row for row in report["alerts"] if row["severity"] == "high")["evidence_event_ids"])

    def test_duplicate_and_expired_event_do_not_trigger(self):
        old = event("first", "2026-01-01T00:00:00Z")
        current = event("second", "2026-01-01T00:00:11+00:00", "success")
        report = detect(load_events([current, old, old]), Rules(
            failures_per_account=2, failures_before_success=2,
        ))
        self.assertEqual(report["events_analyzed"], 2)
        self.assertEqual(report["alerts"], [])

    def test_outside_window_and_conflicting_duplicate(self):
        first = event("first", "2026-01-01T00:00:00Z")
        last = event("last", "2026-01-01T00:10:01Z", "success")
        self.assertEqual(detect(load_events([last, first]), Rules(failures_before_success=1))["alerts"], [])
        with self.assertRaisesRegex(ValueError, "line 2"):
            load_events([first, event("first", "2026-01-01T00:00:00Z", "success")])


if __name__ == "__main__":
    unittest.main()
