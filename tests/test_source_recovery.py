"""Offline recovery policy regressions."""
import sys
import unittest
from pathlib import Path
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import source_recovery as r

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
BASE = "https://publisher.example/old.xml"
PAGE = "https://publisher.example/blog"
ALT = "https://publisher.example/new.xml"
ITEMS = [{"url": "https://publisher.example/article1"}, {"url": "https://publisher.example/article2"}]
GOOD = {"status":"checked","raw_entries":2,"latest_published":NOW.isoformat()}
BAD = {"status":"failed", "raw_entries":0}

class RecoveryTests(unittest.TestCase):
    def run_check(self, prior=None, when=NOW, base=BAD, probe=None, **kw):
        return r.reconcile("publisher", BASE, PAGE, base, [], prior or {}, when,
                           lambda _: ([ALT], "official link"),
                           probe or (lambda *_: (GOOD, ITEMS)),
                           {ITEMS[0]["url"]}, **kw)

    def test_two_separate_validations_then_rollback(self):
        _, detail, state, audit = self.run_check()
        self.assertEqual(state["status"], "candidate_probation")
        self.assertEqual(detail["status"],"failed")
        self.assertEqual(state["candidate_passes"],1)
        items, detail, state, audit = self.run_check(state, NOW+timedelta(hours=2))
        self.assertEqual(state["status"],"alternative_checked")
        self.assertEqual(detail["original_url"],BASE)
        self.assertEqual(items,ITEMS)
        self.assertTrue(any(x["event"]=="alternative_activated" for x in audit))
        _, _, state, audit = self.run_check(state, NOW+timedelta(hours=4), base=GOOD)
        self.assertIsNone(state["active_alternative"])
        self.assertTrue(any(x["event"]=="rollback_to_base" for x in audit))

    def test_one_run_cannot_activate(self):
        _, _, state, _ = self.run_check()
        _, _, state, _ = self.run_check(state, NOW+timedelta(seconds=30))
        self.assertEqual(state["candidate_passes"],1)

    def test_stale_working_base_not_replaced(self):
        stale = dict(GOOD, content_stale=True)
        _, _, state, _ = self.run_check(base=stale)
        _, detail, state, _ = self.run_check(state,NOW+timedelta(hours=2),base=stale)
        self.assertEqual(state["status"],"supplemental_candidate")
        self.assertEqual(detail,stale)

    def test_primary_never_auto_replaced(self):
        _, _, state, _ = self.run_check(primary=True)
        _, detail, state, _ = self.run_check(state,NOW+timedelta(hours=2),primary=True)
        self.assertEqual(detail,BAD)
        self.assertTrue(state["fallback_required"])

    def test_failed_alternate_not_accepted(self):
        _, _, state, _ = self.run_check()
        _, _, state, _ = self.run_check(state,NOW+timedelta(hours=2))
        _, detail, state, _ = self.run_check(state,NOW+timedelta(hours=4),probe=lambda *_:(BAD,[]))
        self.assertIsNone(state["active_alternative"])
        self.assertTrue(state["fallback_required"])
        self.assertEqual(detail,BAD)

    def test_outage_persisted_and_recovery_logged(self):
        _, _, state, audit = self.run_check(permitted=False)
        self.assertEqual(state["outage_started"],NOW.isoformat())
        self.assertEqual(state["failure_streak"],1)
        _, _, state, audit = self.run_check(state,NOW+timedelta(hours=2),base=GOOD)
        self.assertNotIn("outage_started",state)
        self.assertTrue(any(x["event"]=="base_recovered" for x in audit))

    def test_unrelated_and_undated_candidates_rejected(self):
        self.assertFalse(r.healthy_candidate(GOOD,ITEMS,PAGE,NOW,{"https://publisher.example/unrelated"},True))
        self.assertFalse(r.healthy_candidate(dict(GOOD,latest_published=None),ITEMS,PAGE,NOW,set(),False))
        self.assertFalse(r.healthy_candidate(GOOD,[{"url":"https://other.example/1"},{"url":"https://other.example/2"}],PAGE,NOW,set(),False))

    def test_future_and_unknown_freshness_rejected(self):
        self.assertFalse(r.healthy_candidate(dict(GOOD, latest_published=(NOW+timedelta(hours=1)).isoformat()), ITEMS, PAGE, NOW, set(), False))
        self.assertFalse(r.healthy_candidate(dict(GOOD, publication_freshness_unknown=True), ITEMS, PAGE, NOW, set(), False))

    def test_public_url_rejects_ip_and_other_hosts(self):
        with patch.object(r.socket, "getaddrinfo", return_value=[(0,0,0,"",("127.0.0.1",443))]):
            self.assertFalse(r.safe_url(ALT,{"publisher.example"}))
        self.assertFalse(r.safe_url("https://other.example/rss",{"publisher.example"}))
        self.assertFalse(r.safe_url("https://publisher.example@other.example/rss",{"publisher.example"}))

    def test_discovery_no_cross_host_or_guessed_links(self):
        class Resp:
            def __init__(self, content): self.content=content
        with patch.object(r,"public_fetch",side_effect=[Resp(b"User-agent: *\nAllow: /"),Resp(b'<link rel="alternate" type="application/rss+xml" href="/new.xml"><link rel="alternate" type="application/rss+xml" href="https://other.example/feed">')]):
            candidates,_=r.discover(PAGE)
        self.assertEqual(candidates,[ALT])

    def test_robots_disallow(self):
        class Resp: content=b"User-agent: *\nDisallow: /"
        with patch.object(r,"public_fetch",return_value=Resp()):
            result,reason=r.discover(PAGE)
        self.assertEqual(result,[])
        self.assertIn("disallows",reason)

if __name__=="__main__":
    unittest.main()
