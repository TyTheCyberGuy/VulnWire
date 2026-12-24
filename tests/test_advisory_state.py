import datetime as dt
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import advisory_state as a

NOW = dt.datetime(2026, 12, 23, tzinfo=dt.timezone.utc)
CVE = "CVE-2099-1234"
COMP = {"intel": {"status": "checked", "step_outcome": "success"}, "news": {"status": "checked"}}
HEALTH = {"Vendor": {"status": "checked"}}
def kev():
    return {"id": CVE, "type": "cve", "source": "CISA KEV", "cve_ids": [CVE],
            "badges": {"exploitation_status": "confirmed_kev", "cvss_score": 9.8, "priority_label": a.EMERGENCY}}
def vendor():
    return {"id": "vendor-1", "type": "news", "source": "Vendor", "cve_ids": [CVE],
            "badges": {"exploitation_status": "reported_unconfirmed"}, "impact": {"fixed_versions": "1.2"}}
def state(items, prev=None, comp=COMP, health=HEALTH, now=NOW):
    return a.build_state(items, prev or {}, comp, health, now)

class StateTests(unittest.TestCase):
    def test_baseline_and_no_churn(self):
        original = state([kev(), vendor()])
        self.assertEqual(original["changes"], [])
        newer = state([kev(), vendor()], {"advisory_intelligence": original}, now=NOW+dt.timedelta(hours=2))
        self.assertEqual(newer["emergency_candidates"], original["emergency_candidates"])
        self.assertEqual(newer["changes"], [])
    def test_material_revision_not_epss_noise(self):
        old = state([vendor()])
        item = vendor(); item["badges"]["epss_score"] = .99
        self.assertEqual(state([item], {"advisory_intelligence": old})["changes"], [])
        item["impact"]["fixed_versions"] = "1.3"
        new = state([item], {"advisory_intelligence": old})
        self.assertEqual(new["changes"][0]["changed_fields"], ["fixed_versions"])
        self.assertEqual(new["changes"][0]["before"], {"fixed_versions": "1.2"})
        self.assertEqual(state([item], {"advisory_intelligence": new})["changes"], new["changes"])
    def test_legacy_baseline_detects_change(self):
        item = vendor(); item["impact"]["fixed_versions"] = "1.3"
        self.assertEqual(len(state([item], {"items": [vendor()]})["changes"]), 1)
    def test_no_false_revision_on_failed_source(self):
        old = state([vendor()])
        item = vendor(); item["impact"]["fixed_versions"] = "1.3"
        self.assertEqual(state([item], {"advisory_intelligence": old}, health={"Vendor": {"status": "failed"}})["changes"], [])
        item["archived_carryover"] = True
        self.assertEqual(state([item], {"advisory_intelligence": old})["changes"], [])
    def test_no_new_emergency_from_failed_or_reported(self):
        self.assertEqual(state([kev()], comp={"intel": {"status": "degraded", "step_outcome": "failure"}})["emergency_candidates"], [])
        item = vendor(); item["badges"]["priority_label"] = a.EMERGENCY
        self.assertEqual(state([item])["emergency_candidates"], [])
    def test_multi_cve_reports_not_attributed(self):
        item = vendor(); item["cve_ids"].append("CVE-2099-1235")
        self.assertTrue(all(g["maturity"] == "unknown" for g in state([item])["cves"].values()))
    def test_group_preserves_distinct_sources(self):
        result = state([kev(), vendor()])
        self.assertEqual(result["cves"][CVE]["maturity"], "confirmed_kev")
        self.assertEqual(len(result["cves"][CVE]["references"]), 2)
        self.assertEqual(len(result["emergency_candidates"]), 1)
    def test_emergency_revision_reopens(self):
        old = state([kev()])
        item = kev(); item["impact"] = {"fixed_versions": "2.1"}
        new = state([item], {"advisory_intelligence": old})
        self.assertNotEqual(old["emergency_candidates"][0]["id"], new["emergency_candidates"][0]["id"])

    def test_score_metadata_does_not_reopen_but_remains_audited(self):
        old = state([kev()])
        item = kev(); item["badges"]["cvss_score"] = 10
        new = state([item], {"advisory_intelligence": old})
        self.assertEqual(old["emergency_candidates"], new["emergency_candidates"])
        self.assertEqual(new["changes"][0]["changed_fields"], ["cvss_score"])

    def test_legacy_candidate_id_migrates_without_reopening(self):
        old = state([kev()])
        record = next(iter(old["records"].values()))
        record.pop("review_id")
        legacy_id = a.candidate_id(record["facts"], record["alert_revision"])
        self.assertEqual(legacy_id, old["emergency_candidates"][0]["id"])
        item = kev(); item["badges"]["cvss_score"] = 10
        now = state([item], {"advisory_intelligence": old})
        self.assertEqual(now["emergency_candidates"][0]["id"], legacy_id)

    def test_priority_escalation_still_reopens(self):
        old = state([kev()])
        item = kev(); item["badges"]["priority_label"] = "Patch within 48h"
        lower = state([item], {"advisory_intelligence": old})
        self.assertEqual(lower["emergency_candidates"], [])
        raised = state([kev()], {"advisory_intelligence": lower})
        self.assertNotEqual(old["emergency_candidates"][0]["id"], raised["emergency_candidates"][0]["id"])

    def test_checked_sources_deduplicate_publisher_not_claim(self):
        second = vendor(); second["id"] = "another-story"
        comp = {**COMP, "news": {"status":"checked", "step_outcome":"success"}}
        group = state([kev(), vendor(), second], comp=comp)["cves"][CVE]
        self.assertEqual(group["checked_evidence_sources"], {"confirmed_kev":["CISA KEV"], "reported_unconfirmed":["Vendor"]})
        self.assertEqual(len(group["references"]), 2)  # identical public references collapse

    def test_new_kev_evidence_distinct_from_advisory_revision(self):
        old = state([vendor()])
        new = state([vendor(), kev()], {"advisory_intelligence": old})
        self.assertEqual(new["changes"][0]["changed_fields"], ["new_kev_evidence"])
        self.assertEqual(state([vendor(), kev()], {"advisory_intelligence": new})["changes"], new["changes"])
    def test_missing_enrichment_does_not_reset_revision(self):
        old = state([kev()])
        item = kev(); item["badges"]["cvss_score"] = None
        new = state([item], {"advisory_intelligence": old})
        self.assertEqual(new["changes"], [])
        self.assertEqual(new["emergency_candidates"], old["emergency_candidates"])
    def test_emergency_history_catches_up_after_rotation(self):
        old = state([kev()])
        later = state([], {"advisory_intelligence": old}, now=NOW+dt.timedelta(days=1))
        self.assertEqual(later["emergency_candidates"], [])
        self.assertEqual(later["emergency_history"], old["emergency_history"])
        expired = state([], {"advisory_intelligence": later}, now=NOW+dt.timedelta(days=31))
        self.assertEqual(expired["emergency_history"], [])
    def test_reference_metadata_does_not_reopen_emergency(self):
        old = state([kev()])
        item = kev(); item["exploit_reference"] = {"status":"exploit_reference_tagged"}
        new = state([item], {"advisory_intelligence": old})
        self.assertEqual(new["changes"][0]["changed_fields"], ["exploit_reference_status"])
        self.assertEqual(old["emergency_candidates"], new["emergency_candidates"])
        self.assertEqual(new["cves"][CVE]["exploit_reference_evidence"], ["exploit_reference_tagged"])
        self.assertEqual(new["cves"][CVE]["maturity"], "confirmed_kev")
    def test_source_attribution_distinguishes_checked_and_carried_evidence(self):
        item = kev(); item["archived_carryover"] = True
        comp = {**COMP, "news": {"status": "degraded", "step_outcome": "success"}}
        result = state([item, vendor()], comp=comp)["cves"][CVE]
        self.assertEqual(result["maturity"], "confirmed_kev")
        self.assertEqual(result["checked_evidence"], ["reported_unconfirmed"])
        refs = {r["source"]: r for r in result["references"]}
        self.assertFalse(refs["CISA KEV"]["collector_checked"])
        self.assertTrue(refs["Vendor"]["collector_checked"])
        self.assertEqual(refs["CISA KEV"]["exploitation_evidence"], "confirmed_kev")

    def test_timestamp_only_and_failed_sources_not_collector_checked(self):
        for comp in ({"intel": {"status": "timestamp_only"}}, {"intel": {"status": "degraded", "step_outcome": "failure"}}):
            group = state([kev()], comp=comp)["cves"][CVE]
            self.assertEqual(group["checked_evidence"], [])
            self.assertFalse(group["references"][0]["collector_checked"])

    def test_multi_cve_no_source_level_exploit_attribution(self):
        item = vendor()
        item["cve_ids"].append("CVE-2099-1235")
        comp = {**COMP, "news": {"status": "checked", "step_outcome": "success"}}
        for group in state([item], comp=comp)["cves"].values():
            self.assertEqual(group["checked_evidence"], [])
            self.assertFalse(group["references"][0]["single_cve_attribution"])
            self.assertNotIn("exploitation_evidence", group["references"][0])

    def test_metrics_not_detection_claim(self):
        result = a.metrics([{"publication_to_collection_seconds": 12}, {"publication_to_collection_seconds": 30}, {"archived_carryover": True, "publication_to_collection_seconds": 100}], {"A": {"status": "checked_empty"}, "B": {"status": "failed"}}, {"fallback_required": ["B"]})
        self.assertEqual(result["publication_delay_sample_count"], 2)
        self.assertEqual(result["publication_delay_p95_seconds"], 30)
        self.assertEqual(result["sources_checked"], 1)
        self.assertEqual(result["sources_degraded"], 1)
    def test_retention_without_false_retraction(self):
        old = state([vendor()])
        next_state = state([], {"advisory_intelligence": old}, now=NOW+dt.timedelta(days=1))
        self.assertEqual(next_state["records"], old["records"])
        self.assertEqual(next_state["changes"], [])
