"""Offline public-data contract tests, not tests of a downstream alert service."""
import datetime as dt
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
try:
    import feedparser
except ImportError:
    sys.modules['feedparser'] = types.SimpleNamespace(parse=Mock())
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build_feed, collect_intel, collect_news, enrich, source_recovery, vendor_advisories, guidance

NOW = dt.datetime(2026, 12, 23, 16, tzinfo=dt.timezone.utc)
CVE = 'CVE-2099-12345'


def payload(items=None, timestamp=NOW.isoformat()):
    return {'generated_at': timestamp, 'source_run_id': 'fixture', 'items': items or []}


class Phase2Tests(unittest.TestCase):
    def test_reviewed_oracle_link_exact_match_only(self):
        name = "Oracle Security Alerts"
        title = "Oracle Critical Security Patch Update Advisory - December 2026"
        wrong = "https://www.oracle.com/security-alerts/cspunov2026.html"
        right = "https://www.oracle.com/security-alerts/cspudec2026.html"
        self.assertEqual(collect_news.reviewed_link(name, title, wrong), right)
        self.assertEqual(collect_news.reviewed_link(name, title.replace("December", "November"), wrong), wrong)
        self.assertEqual(collect_news.reviewed_link("Other publisher", title, wrong), wrong)
        self.assertEqual(collect_news.reviewed_link(name, title, right), right)

    def test_reviewed_oracle_archive_identity_preserves_first_seen(self):
        old = {"source": "Oracle Security Alerts",
               "title": "Oracle Critical Security Patch Update Advisory - December 2026",
               "url": "https://www.oracle.com/security-alerts/cspunov2026.html",
               "first_seen": NOW.isoformat()}
        old["id"] = collect_news.make_id(old["url"])
        corrected = collect_news.correct_previous_item(old)
        self.assertEqual(corrected["first_seen"], old["first_seen"])
        self.assertEqual(corrected["original_source_url"], old["url"])
        self.assertEqual(corrected["id"], collect_news.make_id(corrected["url"]))
        self.assertEqual(collect_news.correct_previous_item(corrected), corrected)
        self.assertNotEqual(old["id"], corrected["id"])

    def test_fortinet_fallback_keeps_primary_feed(self):
        feed = next(f for f in collect_news.FEEDS if f["name"] == "Fortinet PSIRT")
        self.assertTrue(feed["primary"])
        self.assertEqual(feed["url"], "https://fortiguard.fortinet.com/rss/ir.xml")
        self.assertEqual(collect_news.SOURCE_PUBLICATION_PAGES["Fortinet PSIRT"],
                         "https://fortiguard.fortinet.com/psirt")

    def test_critical_release_without_score(self):
        item = vendor_advisories.php_item({'ghsa_id':'fixture', 'html_url':'https://example.org/a', 'published_at': NOW.isoformat(), 'severity':'critical', 'summary':'Security release'})
        self.assertTrue(item['investigation_candidate'])
        self.assertIsNone(item['badges']['cvss_score'])
        self.assertEqual(item['cve_ids'], [])

    def test_local_privilege_escalation_not_active(self):
        b = enrich.extract_badges('Local privilege escalation requires existing access; no reports of active exploitation. CVSS 8.1')
        self.assertFalse(b['active_exploitation'])
        self.assertNotEqual(b['priority_label'], 'Emergency out-of-band')

    def test_active_exploitation_report_not_confirmed_without_evidence(self):
        b = enrich.extract_badges('The vulnerability is actively exploited.')
        self.assertEqual(b['exploitation_status'], 'reported_unconfirmed')
        self.assertFalse(b['active_exploitation'])
        self.assertTrue(enrich.extract_badges('Listed in KEV', kev=True)['active_exploitation'])

    def test_pre_cve_critical_headline(self):
        self.assertTrue(collect_news.LEAD_RE.search('Critical remote code execution; emergency patch'))
        self.assertEqual(enrich.extract_cves('Critical remote code execution; emergency patch'), [])

    def test_old_cve_new_kev_event_retains_identity(self):
        item=build_feed.normalize({'cve_id': CVE, 'date_added_to_kev': NOW.date().isoformat(), 'badges': {'active_exploitation': True}})
        self.assertEqual(item['cve_ids'], [CVE])
        self.assertEqual(item['type'], 'cve')
        self.assertEqual(item['published'], NOW.date().isoformat())
        self.assertTrue(item['badges']['active_exploitation'])

    def test_missing_cvss_never_zero(self):
        self.assertIsNone(collect_intel.extract_cvss({})['cvss_score'])
        self.assertEqual(collect_intel.extract_cvss({})['rating'], 'Unknown')

    def test_failed_component_does_not_hide_healthy_input(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); files=[root / n for n in ('news.json','intel.json','movers.json')]; output=root/'feed.json'
            stamp=dt.datetime.now(dt.timezone.utc).isoformat()
            files[0].write_text(json.dumps(payload([{'id':'news','type':'news','title':'Vendor notice'}],stamp)))
            files[1].write_text(json.dumps(payload([{'cve_id':CVE}], '2020-01-01T00:00:00Z')))
            files[2].write_text('invalid json')
            with patch.object(build_feed,'SOURCES',files), patch.object(build_feed,'OUT',output), patch.dict(os.environ, {'NEWS_OUTCOME':'success','INTEL_OUTCOME':'failure','MOVERS_OUTCOME':'failure'}):
                build_feed.main()
            data=json.loads(output.read_text())
            self.assertEqual(data['item_count'],2)
            self.assertEqual(data['component_health']['news']['status'],'checked')
            self.assertEqual(data['component_health']['intel']['status'],'degraded')
            self.assertEqual(data['component_health']['movers']['status'],'unavailable')
            self.assertEqual(data['intel_generated_at'],'2020-01-01T00:00:00Z')
            self.assertFalse(output.with_suffix('.tmp').exists())

    def test_missed_scan_stale_or_invalid_timestamp(self):
        self.assertEqual(build_feed.component_health(payload(timestamp=(NOW-dt.timedelta(hours=5)).isoformat()),'success',NOW,4)['status'],'stale')
        self.assertEqual(build_feed.component_health(payload(timestamp='bad'),'success',NOW,4)['status'],'unavailable')
        self.assertEqual(build_feed.component_health(payload(timestamp=(NOW+dt.timedelta(hours=1)).isoformat()),'success',NOW,4)['status'],'unavailable')
        self.assertEqual(build_feed.component_health(payload(),None,NOW,4)['status'],'timestamp_only')

    def test_data_retention_is_not_acknowledgment(self):
        item=build_feed.normalize({'id':'public-1','type':'news','published':'2020-01-01T00:00:00Z'})
        self.assertNotIn('acknowledged',item)
        self.assertNotIn('read',item)

    def test_distinct_same_title_advisories_are_preserved(self):
        items=[{'id':'a','title':'Security update','enrichment_status':'primary_advisory','cve_ids':[CVE]}, {'id':'b','title':'Security update','enrichment_status':'primary_advisory','cve_ids':['CVE-2099-12346']}]
        self.assertEqual(len(collect_news.dedupe(items + [dict(items[0])])),2)

    def test_corrected_exploitation_claim_not_confirmed(self):
        b=enrich.extract_badges('No evidence that the vulnerability is actively exploited.')
        self.assertEqual(b['exploitation_status'],'no_known_exploitation')
        self.assertFalse(b['active_exploitation'])

    def test_vendor_revision_keeps_id_and_new_versions(self):
        a={'ghsa_id':'fixture','html_url':'https://example.org/a','published_at':NOW.isoformat(),'updated_at':NOW.isoformat(),'severity':'critical','summary':'Security release','vulnerabilities':[{'vulnerable_version_range':'< 2.0','patched_versions':'2.0'}]}
        old=vendor_advisories.php_item(a)
        a['updated_at']=(NOW+dt.timedelta(hours=1)).isoformat(); a['vulnerabilities'][0]['vulnerable_version_range']='< 2.1'
        new=vendor_advisories.php_item(a)
        self.assertEqual(old['id'],new['id']); self.assertNotEqual(old['updated_at'],new['updated_at']); self.assertEqual(new['impact']['affected_versions'],'< 2.1')

    def test_invalid_kev_catalog_cannot_report_success(self):
        for broken in ({}, {'vulnerabilities': []}, {'count':2,'vulnerabilities':[{'cveID':CVE,'dateAdded':'2026-12-23'}]}):
            resp=Mock(); resp.json.return_value=broken
            with self.subTest(broken=broken), patch.object(collect_intel.requests,'get',return_value=resp):
                with self.assertRaises(ValueError): collect_intel.fetch_kev(25)

    def test_recovery_failure_requests_fallback(self):
        _, _, state, _=source_recovery.reconcile('example','https://example.org/feed','https://example.org/',{'status':'failed'},[],{},NOW,lambda _: ([], 'unavailable'),lambda *_: ({},[]),set())
        self.assertTrue(state['fallback_required']); self.assertTrue(state['outage_started']); self.assertIsNone(state.get('active_alternative'))

    def test_no_rce_inside_ordinary_words(self):
        self.assertIsNone(enrich.classify_impact('The source reports a resource allocation update.'))
        self.assertEqual(enrich.classify_impact('Critical RCE in product'), 'Remote Code Execution')

    def test_vendor_only_is_not_specific_product(self):
        self.assertEqual(guidance.extract_targets('Fortinet FortiWeb notice')['product'], 'Fortinet FortiWeb')
        self.assertIsNone(guidance.extract_targets('A financial exchange announced earnings')['product'])
        self.assertIsNone(guidance.extract_targets('Ivanti ITSM update')['product'])
        self.assertFalse(guidance.extract_targets('PHP storage extension')['is_appliance'])

    def test_mover_badges_use_same_cvss_version(self):
        item=build_feed.normalize({'type':'epss_mover','cve_id':CVE,'severity':{'cvss_score':9.3,'cvss_version':'4.0','rating':'Critical','cvss_v3_score':8.1},'badges':{'cvss_score':8.1,'cvss_rating':'Critical'}})
        self.assertEqual(item['badges']['cvss_score'],9.3)
        self.assertEqual(item['badges']['cvss_version'],'4.0')
        self.assertEqual(item['badges']['cvss_rating'],'Critical')

    def test_production_workflow_isolates_collectors(self):
        content=(Path(__file__).resolve().parents[1]/'.github/workflows/collect.yml').read_text()
        self.assertIn('cron: "17 */2 * * *"',content)
        for name in ('intel','news','movers'):
            self.assertIn('id: '+name+'\n        continue-on-error: true',content)
        self.assertLess(content.index('Commit updated data'),content.index('Surface collector failures'))

if __name__=='__main__': unittest.main()
