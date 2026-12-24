import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_feed as f
from epss_due import due

class FeedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.out = root / "feed.json"
        self.paths = [root / (n+".json") for n in ("news", "intel", "movers")]
        self.now = datetime.now(timezone.utc)
        self.news = {"id":"n1","type":"news","title":"news","source":"publisher","cve_ids":["CVE-2024-3400"],"published":self.now.isoformat()}
        self.intel = {"cve_id":"CVE-2024-3400","title":"advisory","source":"CISA KEV","badges":{"exploitation_status":"confirmed_kev","priority_label":"Emergency out-of-band"}}
        self.mover = {"id":"m1","type":"epss_mover","cve_ids":["CVE-2023-44487"]}
        for path, item in zip(self.paths, (self.news,self.intel,self.mover)):
            self.write(path, [item])
        self.addCleanup(patch.stopall)
        patch.object(f,"OUT",self.out).start()
        patch.object(f,"SOURCES",self.paths).start()
        patch.dict(os.environ,{"NEWS_OUTCOME":"success","INTEL_OUTCOME":"success","MOVERS_OUTCOME":"success"}).start()
        f.main()

    def write(self,path,items,stamp=None):
        path.write_text(json.dumps({"generated_at":stamp or self.now.isoformat(),"items":items,
                         "feed_health_details":{"publisher":{"status":"checked"}}}))

    def read(self):
        return json.loads(self.out.read_text())

    def test_missing_and_corrupt_inputs_carry_history_not_new_evidence(self):
        self.paths[1].unlink()
        self.paths[2].write_text("{bad")
        f.main()
        data=self.read()
        for kind in ("intel","movers"):
            self.assertEqual(data["component_health"][kind]["status"],"unavailable")
            self.assertEqual(data["component_health"][kind]["fallback"],"historical")
        self.assertEqual(sum(bool(i.get("archived_carryover")) for i in data["items"]),2)
        self.assertFalse(data["advisory_intelligence"]["emergency_candidates"])
        summary=json.loads(self.out.with_name("watch_summary.json").read_text())
        self.assertEqual(summary["component_health"],data["component_health"])

    def test_malformed_nested_record_and_recovery(self):
        self.write(self.paths[1],[dict(self.intel,badges=["invalid"])])
        f.main()
        self.assertEqual(self.read()["component_health"]["intel"]["status"],"unavailable")
        self.write(self.paths[1],[self.intel])
        f.main()
        self.assertEqual(self.read()["component_health"]["intel"]["status"],"checked")
        self.assertFalse(any(i.get("archived_carryover") for i in self.read()["items"]))

    def test_valid_empty_is_not_missing(self):
        self.write(self.paths[1],[])
        f.main()
        self.assertEqual(self.read()["component_health"]["intel"]["status"],"checked")
        self.assertFalse(any(i.get("type")=="cve" for i in self.read()["items"]))

    def test_stale_and_failed_not_current(self):
        self.write(self.paths[1],[self.intel],(self.now-timedelta(hours=6)).isoformat())
        with patch.dict(os.environ,{"NEWS_OUTCOME":"failure"}):
            f.main()
        self.assertEqual(self.read()["component_health"]["intel"]["status"],"stale")
        self.assertEqual(sum(bool(i.get("archived_carryover")) for i in self.read()["items"]),2)

    def test_total_failure_preserves_published_bytes(self):
        previous=self.out.read_bytes()
        for path in self.paths: path.unlink()
        with self.assertRaises(ValueError): f.main()
        self.assertEqual(self.out.read_bytes(),previous)

    def test_epss_corrupt_missing_and_future_artifacts_are_due(self):
        from datetime import timezone
        now = datetime(2026, 12, 24, 14, tzinfo=timezone.utc)
        path = self.paths[2]
        self.write(path, [self.mover], now.isoformat())
        self.assertFalse(due(path, now))
        self.write(path, [self.mover], (now-timedelta(days=1)).isoformat())
        self.assertTrue(due(path, now))
        self.assertFalse(due(path, now.replace(hour=9)))
        self.write(path, [self.mover], (now+timedelta(days=1)).isoformat())
        self.assertTrue(due(path, now))
        path.write_text("bad")
        self.assertTrue(due(path, now))
        path.unlink()
        self.assertTrue(due(path, now))

    def test_corrupt_baseline_does_not_silently_reset_history(self):
        self.out.write_text("broken")
        with self.assertRaises(ValueError): f.main()
        self.assertEqual(self.out.read_text(),"broken")

if __name__ == "__main__":
    unittest.main()
