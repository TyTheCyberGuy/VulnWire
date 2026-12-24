"""Deterministic regressions: no network, no secrets, no repository writes."""
import sys
import types
import unittest
from pathlib import Path
from datetime import datetime, timezone, timedelta
from unittest.mock import Mock, patch

# GitHub Actions provides the real dependency; the unit mocks below also run
# in a limited local environment without an installed feedparser.
try:
    import feedparser
except ImportError:
    sys.modules["feedparser"] = types.SimpleNamespace(parse=Mock())

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import collect_news
import collect_intel
import enrich
import guidance
import vendor_advisories

PHP_IDS = ["CVE-2026-151070", "CVE-2026-128988", "CVE-2026-150630", "CVE-2026-150691", "CVE-2026-151113"]


def mock_response(status=200):
    response = Mock()
    response.status_code = status
    response.url = "https://example.org/feed"
    response.content = b"<rss/>"
    response.headers = {"Content-Type": "application/rss+xml"}
    return response


class IntelReliabilityTests(unittest.TestCase):
    def test_php_critical_headline_is_retained_without_cve(self):
        entry = types.SimpleNamespace(
            title="PHP fixes two critical RCE flaws in Apache mod_php",
            summary="Security updates issued.", link="https://example.org/php-security",
        )
        parsed = types.SimpleNamespace(entries=[entry], version="rss20", bozo=False)
        health = {}
        feed = {"name": "Mock news", "url": "https://example.org/feed"}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            items = collect_news.collect_feed(feed, health, budget=[0])
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["investigation_candidate"])
        self.assertEqual(items[0]["cve_ids"], [])
        self.assertEqual(items[0]["enrichment_status"], "rss_only")
        self.assertEqual(health["Mock news"]["raw_entries"], 1)
        self.assertEqual(health["Mock news"]["status"], "checked")
        self.assertEqual(guidance.extract_targets(entry.title)["product"], "PHP mod_php")

    def test_benign_parser_warning_preserves_success(self):
        entry = types.SimpleNamespace(title="Critical RCE in PHP", summary="Security update", link="https://example.org/advisory")
        warning = type("NonXMLContentType", (Exception,), {})()
        parsed = types.SimpleNamespace(entries=[entry], version="rss20", bozo=True, bozo_exception=warning)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed) as parser:
            self.assertEqual(len(collect_news.collect_feed({"name":"feed", "url":"https://example.org/feed"}, health, budget=[0])), 1)
        self.assertEqual(health["feed"]["status"], "checked")
        self.assertEqual(health["feed"]["parse_warning"], "NonXMLContentType")
        self.assertEqual(parser.call_args.kwargs["response_headers"]["content-type"], "application/rss+xml")

    def test_malformed_feed_not_counted_as_success(self):
        warning = type("SAXParseException", (Exception,), {})()
        parsed = types.SimpleNamespace(entries=[], version="rss20", bozo=True, bozo_exception=warning)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            self.assertEqual(collect_news.collect_feed({"name":"malformed", "url":"https://example.org/feed"}, health), [])
        self.assertEqual(health["malformed"]["status"], "partial")
        self.assertNotIn("last_successful_check", health["malformed"])

    def test_priority_news_beyond_ordinary_feed_limit(self):
        entries = [types.SimpleNamespace(title=f"Routine update {i}", summary="", link=f"https://example.org/{i}") for i in range(15)]
        entries.append(types.SimpleNamespace(title="Critical PHP RCE", summary="", link="https://example.org/critical"))
        parsed = types.SimpleNamespace(entries=entries, version="rss20", bozo=False)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            items = collect_news.collect_feed({"name":"large", "url":"https://example.org/feed"}, health, budget=[0])
        self.assertTrue(any(item["title"] == "Critical PHP RCE" for item in items))
        self.assertEqual(health["large"]["entries_examined"], 16)
        self.assertFalse(health["large"]["priority_window_truncated"])

    def test_undated_feed_is_not_assumed_fresh(self):
        entry = types.SimpleNamespace(title="Critical RCE in PHP", summary="Security update", link="https://example.org/advisory")
        parsed = types.SimpleNamespace(entries=[entry], version="rss20", bozo=False)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            collect_news.collect_feed({"name":"undated", "url":"https://example.org/feed"}, health, budget=[0])
        self.assertTrue(health["undated"]["publication_freshness_unknown"])
        self.assertEqual(health["undated"]["missing_publication_dates"], 1)

    def test_future_date_cannot_mask_stale_source_or_create_fresh_publication(self):
        now = datetime.now(timezone.utc)
        old = now - timedelta(days=10)
        future = now + timedelta(days=40)
        def entry(title, slug, date):
            return types.SimpleNamespace(title=title, summary="Security advisory", link=f"https://example.org/{slug}", published_parsed=date.utctimetuple())
        parsed = types.SimpleNamespace(entries=[entry("Critical RCE in PHP", "future", future), entry("Critical RCE in PHP", "old", old)], version="rss20", bozo=False)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            items = collect_news.collect_feed({"name":"dated", "url":"https://example.org/feed"}, health, budget=[0])
        detail = health["dated"]
        self.assertEqual(detail["future_publication_dates"], 1)
        self.assertEqual(detail["missing_publication_dates"], 0)
        self.assertEqual(detail["latest_published"], old.isoformat(timespec="seconds"))
        self.assertTrue(detail["publication_freshness_unknown"])
        self.assertTrue(detail["content_stale"])
        future_item = next(i for i in items if i["url"].endswith("/future"))
        self.assertIsNone(future_item["published"])
        self.assertEqual(future_item["reported_future_publication"], future.isoformat(timespec="seconds"))
        self.assertTrue(future_item["investigation_candidate"])

    def test_all_future_dates_do_not_establish_any_publication_freshness(self):
        future = datetime.now(timezone.utc) + timedelta(days=40)
        entry = types.SimpleNamespace(title="Critical RCE in PHP", summary="Security advisory", link="https://example.org/future", published_parsed=future.utctimetuple())
        parsed = types.SimpleNamespace(entries=[entry], version="rss20", bozo=False)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            items = collect_news.collect_feed({"name":"future", "url":"https://example.org/feed"}, health, budget=[0])
        self.assertEqual(health["future"]["future_publication_dates"], 1)
        self.assertIsNone(health["future"]["latest_published"])
        self.assertTrue(health["future"]["publication_freshness_unknown"])
        self.assertIsNone(items[0]["published"])

    def test_registry_does_not_count_manual_sources_as_checked(self):
        active = {feed["name"] for feed in collect_news.FEEDS}
        for name, record in collect_news.SOURCE_REGISTRY.items():
            with self.subTest(name=name):
                self.assertNotIn(name, active)
                self.assertIn(record["status"], ("manual", "consolidated"))
                if record["status"] == "manual":
                    self.assertTrue(record["url"].startswith("https://"))
                else:
                    self.assertIn(record["replacement"], active)

    def test_valid_empty_feed(self):
        parsed = types.SimpleNamespace(entries=[], version="rss20", bozo=False)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            self.assertEqual(collect_news.collect_feed({"name":"empty", "url":"https://example.org/feed"}, health), [])
        self.assertEqual(health["empty"]["status"], "checked_empty")
        self.assertIn("last_successful_check", health["empty"])

    def test_nonfeed_http_success_is_not_a_successful_check(self):
        parsed = types.SimpleNamespace(entries=[], version="", bozo=False)
        health = {}
        with patch.object(collect_news.requests, "get", return_value=mock_response()), patch.object(collect_news.feedparser, "parse", return_value=parsed):
            self.assertEqual(collect_news.collect_feed({"name":"html", "url":"https://example.org/feed"}, health), [])
        self.assertEqual(health["html"]["status"], "invalid_feed")
        self.assertNotIn("last_successful_check", health["html"])

    def test_http_error(self):
        response = mock_response(403)
        response.raise_for_status.side_effect = collect_news.requests.HTTPError("403")
        health = {}
        with patch.object(collect_news.requests, "get", return_value=response):
            self.assertEqual(collect_news.collect_feed({"name":"blocked", "url":"https://example.org/feed"}, health), [])
        self.assertEqual(health["blocked"]["status"], "failed")
        self.assertEqual(health["blocked"]["http_status"], 403)

    def test_cvss_4_and_3(self):
        for text in ("CVSS v4.0 score of 9.3", "CVSS 4.0: 9.3", "CVSS v3.1 score: 9.3"):
            with self.subTest(text=text):
                self.assertEqual(enrich.extract_badges(text)["cvss_score"], 9.3)
        self.assertEqual(collect_intel.extract_cvss({"metrics":{"cvssMetricV40":[{"cvssData":{"version":"4.0","baseScore":9.3,"baseSeverity":"CRITICAL"}}]}})["cvss_score"], 9.3)

    def test_exploitation_not_equated_to_reporting(self):
        for text in ("No reports of these vulnerabilities being exploited in the wild.", "The flaw is not actively exploited."):
            badges = enrich.extract_badges(text)
            self.assertFalse(badges["active_exploitation"])
            self.assertEqual(badges["exploitation_status"], "no_known_exploitation")
        badges = enrich.extract_badges("The flaw is reportedly being actively exploited.")
        self.assertFalse(badges["active_exploitation"])
        self.assertEqual(badges["exploitation_status"], "reported_unconfirmed")
        self.assertTrue(enrich.extract_badges("Known exploited", kev=True)["active_exploitation"])

    def test_php_fixture_ids_with_synthetic_vendor_critical_rating(self):
        for i, cve in enumerate(PHP_IDS):
            with self.subTest(cve=cve):
                item = vendor_advisories.php_item({
                    "ghsa_id": f"test-{i}", "cve_id": cve, "severity": "critical",
                    "state": "published", "html_url": f"https://example.org/advisories/{i}",
                    "published_at": "2026-12-17T14:00:00Z", "summary": "PHP security update",
                    "vulnerabilities": [{"package": {"name":"PHP component"},
                                         "vulnerable_version_range":"< 8.5.14",
                                         "patched_versions":"8.5.14"}],
                })
                self.assertEqual(item["cve_ids"], [cve])
                self.assertEqual(item["badges"]["cvss_rating"], "Critical")
                self.assertTrue(item["investigation_candidate"])
                self.assertFalse(item["badges"]["active_exploitation"])
                self.assertEqual(item["impact"]["fixed_versions"], "8.5.14")
                self.assertEqual(item["enrichment_status"], "primary_advisory")

    def test_unpublished_vendor_advisory_not_collected(self):
        self.assertIsNone(vendor_advisories.php_item({"ghsa_id":"private", "html_url":"https://example.org/private", "state":"draft", "published_at":"2026-12-17"}))


if __name__ == "__main__":
    unittest.main()
