import datetime as dt
import sys
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_feed

NOW = dt.datetime(2026, 12, 24, tzinfo=dt.timezone.utc)
STAMP = NOW.isoformat()

class SummaryTests(unittest.TestCase):
    def test_bounded_metadata_and_matching_run(self):
        items = [{"id": str(i), "type": "news", "source": "Vendor", "investigation_candidate": True,
                  "first_seen": STAMP, "analysis": "not copied", "private_ack": True}
                 for i in range(3)]
        changes = [{"id": str(i), "cve_ids": ["CVE-2099-1234"], "observed_at": STAMP,
                    "after": {"affected_versions": "private fixture"}} for i in range(3)]
        feed = {"source_run_id": "run", "generated_at": STAMP, "items": items,
                "component_health": {"news": {"status": "degraded"}},
                "advisory_intelligence": {"changes": changes, "emergency_candidates": []},
                "source_recovery": {"fallback_required": ["Vendor"]}}
        s = build_feed.watch_summary(feed, NOW, limit=2)
        self.assertEqual(s["source_run_id"], "run")
        self.assertEqual(s["component_health"], feed["component_health"])
        self.assertEqual(s["source_recovery"]["fallback_required"], ["Vendor"])
        self.assertEqual(s["change_count"], 3)
        self.assertTrue(s["changes_truncated"])
        self.assertEqual(s["recent_lead_count"], 3)
        self.assertTrue(s["recent_leads_truncated"])
        self.assertEqual(len(s["recent_changes"]), 2)
        self.assertNotIn("after", s["recent_changes"][0])
        self.assertNotIn("analysis", s["recent_leads"][0])
        self.assertNotIn("private_ack", s["recent_leads"][0])

    def test_date_only_kev_is_not_missed(self):
        feed = {"items": [{"id": "CVE-2099-1234", "type": "cve", "cve_ids": ["CVE-2099-1234"],
                           "published": NOW.date().isoformat()}]}
        self.assertEqual(build_feed.watch_summary(feed, NOW)["recent_lead_count"], 1)

    def test_old_or_routine_news_not_in_recent_leads(self):
        old = (NOW - dt.timedelta(days=4)).isoformat()
        feed = {"items": [{"id": "old", "investigation_candidate": True, "first_seen": old},
                          {"id": "routine", "first_seen": STAMP},
                          {"id": "precve", "investigation_candidate": True, "first_seen": STAMP}]}
        s = build_feed.watch_summary(feed, NOW)
        self.assertEqual([i["id"] for i in s["recent_leads"]], ["precve"])
        self.assertFalse(s["recent_leads_truncated"])

    def test_build_publishes_matching_run_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            inputs = [path / name for name in ("news.json", "intel.json", "movers.json")]
            for source in inputs:
                source.write_text(json.dumps({"generated_at": STAMP, "items": []}))
            out = path / "feed.json"
            with patch.object(build_feed, "SOURCES", inputs), patch.object(build_feed, "OUT", out), patch.dict("os.environ", {"GITHUB_RUN_ID": "test"}):
                build_feed.main()
            feed = json.loads(out.read_text())
            summary = json.loads((path / "watch_summary.json").read_text())
            self.assertEqual(summary["source_run_id"], feed["source_run_id"])
            self.assertEqual(summary["generated_at"], feed["generated_at"])
            self.assertEqual(summary["component_health"], feed["component_health"])
