import json
import unittest
from pathlib import Path

import log_triage


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sample_production_logs.txt"


class LogTriageTests(unittest.TestCase):
    def test_hdfs_timestamp_normalization(self):
        line = (
            "081109 214043 2561 WARN dfs.DataNode$DataXceiver: "
            "10.251.30.85:50010:Got exception while serving blk_1 to /10.0.0.1:"
        )
        self.assertEqual(log_triage.parse_timestamp(line), "2008-11-09T21:40:43")

    def test_single_fallback_event_has_required_contract(self):
        text = SAMPLE.read_text(encoding="utf-8", errors="replace")
        candidates = log_triage.collect_candidates(text, max_candidates=3)
        event = log_triage.heuristic_event(candidates)
        self.assertEqual(set(event), set(log_triage.REQUIRED_KEYS))
        self.assertEqual(event["service_name"], "dfs.DataNode$DataXceiver")
        self.assertEqual(event["error_severity"], "WARNING")

    def test_all_events_extracts_hdfs_warnings(self):
        text = SAMPLE.read_text(encoding="utf-8", errors="replace")
        events = log_triage.hdfs_warning_error_events(text)
        self.assertEqual(len(events), 80)
        self.assertTrue(all(event["error_severity"] == "WARNING" for event in events))
        self.assertTrue(all(set(event) == set(log_triage.REQUIRED_KEYS) for event in events))

    def test_all_events_can_include_source_line(self):
        text = SAMPLE.read_text(encoding="utf-8", errors="replace")
        events = log_triage.hdfs_warning_error_events(text, include_source=True)
        self.assertEqual(events[0]["source_line_number"], 78)
        self.assertIn("WARN dfs.DataNode$DataXceiver", events[0]["raw_log_line"])

    def test_all_events_output_is_json_serializable(self):
        text = SAMPLE.read_text(encoding="utf-8", errors="replace")
        events = log_triage.hdfs_warning_error_events(text)
        encoded = json.dumps(events, ensure_ascii=False, separators=(",", ":"))
        self.assertTrue(encoded.startswith("["))
        self.assertTrue(encoded.endswith("]"))


if __name__ == "__main__":
    unittest.main()
