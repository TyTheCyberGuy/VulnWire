"""Additive, public-source evidence tracking. No enterprise or acknowledgment data."""
import hashlib
import json
import math
import re
from datetime import timedelta, datetime

CVE = re.compile(r"CVE-\d{4}-\d{4,}\Z", re.I)
CHECKED = {"checked", "checked_empty", "checked_filtered"}
EMERGENCY = "Emergency out-of-band"
FIELDS = ("cve_ids", "exploitation", "cvss_score", "cvss_version", "cvss_rating",
          "impact_type", "affected_versions", "fixed_versions", "priority_label", "exploit_reference_status")

# Public review candidates retain the existing priority classification. Only
# material changes reopen them; numerical metadata remains fully auditable.
REVIEW_FIELDS = {"cve_ids", "exploitation", "impact_type", "affected_versions",
                 "fixed_versions", "priority_label"}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]

def cves(item):
    return sorted({s.upper() for s in (item.get("cve_ids") or []) if isinstance(s, str) and CVE.fullmatch(s)})

def identity(item):
    # Keep distinct publisher advisories; ignore changing URLs for structured IDs.
    value = item.get("ghsa_id") or item.get("id")
    return digest([item.get("type"), item.get("source"), value]) if value else None

def exploitation(item):
    b = item.get("badges") or {}
    if item.get("type") == "cve" and item.get("source") == "CISA KEV" and b.get("exploitation_status") == "confirmed_kev":
        return "confirmed_kev"
    if b.get("exploitation_status") in ("reported_unconfirmed", "no_known_exploitation"):
        return b["exploitation_status"]
    return "unknown"

def normalize_text(value):
    return " ".join(value.split()) if isinstance(value, str) and value.strip() else None

def facts(item):
    b, impact = item.get("badges") or {}, item.get("impact") or {}
    return dict(cve_ids=cves(item), exploitation=exploitation(item),
                cvss_score=b.get("cvss_score"), cvss_version=b.get("cvss_version"),
                cvss_rating=b.get("cvss_rating"), impact_type=normalize_text(item.get("impact_type")),
                affected_versions=normalize_text(impact.get("affected_versions")),
                fixed_versions=normalize_text(impact.get("fixed_versions")),
                priority_label=b.get("priority_label"),
                exploit_reference_status=(item.get("exploit_reference") or {}).get("status"))

def candidate_id(f, revision):
    ids = f.get("cve_ids") or []
    if len(ids) != 1:
        return None
    # Match the legacy candidate hash at migration; persist it across metadata churn.
    return digest([ids[0], {k: v for k, v in f.items() if k != "exploit_reference_status"}, revision])


def timestamp(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError, TypeError):
        return None

def within(value, cutoff):
    dt = timestamp(value)
    return bool(dt and dt.tzinfo and dt >= cutoff)

def eligible(item):
    return bool(identity(item) and (cves(item) or item.get("investigation_candidate") or item.get("ghsa_id")))

def observed(item, components, health):
    if item.get("archived_carryover"):
        return False
    kind = {"cve": "intel", "epss_mover": "movers"}.get(item.get("type"), "news")
    if components.get(kind, {}).get("status") not in ("checked", "timestamp_only", "degraded"):
        return False
    if components.get(kind, {}).get("step_outcome") in ("failure", "cancelled", "skipped"):
        return False
    if kind == "news" and health.get(item.get("source"), {}).get("status") not in CHECKED:
        return False
    return True

def checked_evidence(item, components, health):
    """A collector check, not independent verification of a publisher claim."""
    if not observed(item, components, health):
        return False
    kind = {"cve": "intel", "epss_mover": "movers"}.get(item.get("type"), "news")
    component = components.get(kind, {})
    return component.get("step_outcome") == "success" and (
        component.get("status") == "checked" or
        (kind == "news" and component.get("status") == "degraded"))


def public_ref(item):
    return {"title": item.get("title"), "source": item.get("source"), "url": item.get("url")}

def build_state(items, previous, components, health, now):
    stamp = now.isoformat(timespec="seconds")
    old = previous.get("advisory_intelligence") or {}
    cutoff = now - timedelta(days=90)
    records = {k: v for k, v in old.get("records", {}).items() if within(v.get("last_observed_at"), cutoff)}
    # On upgrade, seed from the previous public feed, without manufacturing revisions.
    if not old:
        for item in previous.get("items", []):
            if eligible(item):
                records[identity(item)] = {"facts": facts(item), "last_observed_at": stamp, "revision": 0}
    changes = [e for e in old.get("changes", []) if within(e.get("observed_at"), now - timedelta(days=30))]
    for item in items:
        if not eligible(item) or not observed(item, components, health):
            continue
        key, current = identity(item), facts(item)
        prior = records.get(key)
        revision = prior.get("revision", 0) if prior else 0
        alert_revision = prior.get("alert_revision", revision) if prior else 0
        review_id = prior.get("review_id") if prior else None
        if prior:
            # An absent field at schema upgrade is an unknown baseline.
            prior["facts"].setdefault("exploit_reference_status", None)
            if not review_id:
                review_id = candidate_id(prior["facts"], alert_revision)
            # Transient enrichment loss is not a verified correction. Preserve known
            # facts until a later observation supplies a replacement.
            for field in FIELDS:
                if field != "cve_ids" and (current[field] is None or
                        (field in ("exploitation", "exploit_reference_status") and current[field] == "unknown") or
                        (field == "cvss_rating" and current[field] == "Unknown")):
                    current[field] = prior["facts"].get(field)
        if prior and prior["facts"] != current:
            changed = [f for f in FIELDS if prior["facts"].get(f) != current.get(f)]
            revision += 1
            if REVIEW_FIELDS.intersection(changed):
                alert_revision += 1
                review_id = None
            changes.append({"id": digest([key, revision, stamp]), "record_id": key,
                            "observed_at": stamp, "changed_fields": changed, 
                            "before": {f: prior["facts"].get(f) for f in changed},
                            "after": {f: current.get(f) for f in changed},
                            "cve_ids": current["cve_ids"], **public_ref(item)})
        records[key] = {"facts": current, "last_observed_at": stamp, "revision": revision,
                        "alert_revision": alert_revision,
                        "review_id": review_id or candidate_id(current, alert_revision)}
    # Group references by CVE without merging distinct advisory records or inferring
    # exploitation in one CVE from an unrelated CVE in the same article.
    groups = {}
    alerts = {}
    for item in items:
        if not eligible(item):
            continue
        f = facts(item)
        for cve in f["cve_ids"]:
            group = groups.setdefault(cve, {"evidence": [], "references": [], "exploit_reference_evidence": [],
                                             "checked_evidence": [], "checked_exploit_reference_evidence": []})
            checked = checked_evidence(item, components, health)
            status = f["exploitation"]
            if status != "unknown" and len(f["cve_ids"]) == 1:
                if status not in group["evidence"]:
                    group["evidence"].append(status)
                if checked and status not in group["checked_evidence"]:
                    group["checked_evidence"].append(status)
            reference_status = f.get("exploit_reference_status")
            if len(f["cve_ids"]) == 1 and reference_status not in (None, "unknown"):
                if reference_status not in group["exploit_reference_evidence"]:
                    group["exploit_reference_evidence"].append(reference_status)
                if checked and reference_status not in group["checked_exploit_reference_evidence"]:
                    group["checked_exploit_reference_evidence"].append(reference_status)
            ref = {**public_ref(item), "observed_this_run": observed(item, components, health),
                   "collector_checked": checked, "single_cve_attribution": len(f["cve_ids"]) == 1}
            if len(f["cve_ids"]) == 1:
                ref["exploitation_evidence"] = status
                if reference_status not in (None, "unknown"):
                    ref["exploit_reference_evidence"] = reference_status
            if ref not in group["references"]:
                group["references"].append(ref)
            # Only existing emergency classification, confirmed KEV, single CVE.
            # This is an inbox candidate, NOT a new P1 rule or exposure assertion.
            if (status == "confirmed_kev" and len(f["cve_ids"]) == 1 and
                    f["priority_label"] == EMERGENCY and observed(item, components, health)):
                record = records.get(identity(item), {})
                alerts[cve] = {"id": record.get("review_id") or candidate_id(record.get("facts", f), record.get("alert_revision", record.get("revision", 0))),
                               "cve_id": cve, "evidence": status, **public_ref(item)}
    for group in groups.values():
        e = group["evidence"]
        group["maturity"] = ("confirmed_kev" if "confirmed_kev" in e else
                             "reported_unconfirmed" if "reported_unconfirmed" in e else
                             "no_known_exploitation" if "no_known_exploitation" in e else "unknown")
        group["evidence"].sort()
        group["exploit_reference_evidence"].sort()
        group["checked_evidence"].sort()
        group["checked_exploit_reference_evidence"].sort()
        # Distinct publisher labels are investigative leads, not independent
        # corroboration. Syndication can repeat the same original claim.
        sources = {}
        for ref in group["references"]:
            evidence = ref.get("exploitation_evidence")
            if ref.get("collector_checked") and evidence not in (None, "unknown") and ref.get("source"):
                sources.setdefault(evidence, set()).add(ref["source"])
        group["checked_evidence_sources"] = {key: sorted(values) for key, values in sorted(sources.items())}
    # A new KEV entry is a distinct escalation even when no existing advisory
    # record changed. Do not manufacture this event on a first-ever baseline.
    previous_confirmed = {cve for record in (old.get("records") or {}).values()
                          if record["facts"].get("exploitation") == "confirmed_kev"
                          for cve in record["facts"].get("cve_ids", [])}
    previous_confirmed.update(cve for item in previous.get("items", [])
                              if exploitation(item) == "confirmed_kev" for cve in cves(item))
    if previous.get("items") or old:
        for item in items:
            if exploitation(item) != "confirmed_kev" or not observed(item, components, health):
                continue
            for cve in cves(item):
                if cve in previous_confirmed:
                    continue
                previous_confirmed.add(cve)
                changes.append({"id": digest(["new_kev", cve, stamp]),
                                "observed_at": stamp, "changed_fields": ["new_kev_evidence"],
                                "before": {}, "after": {"exploitation": "confirmed_kev"},
                                "cve_ids": [cve], **public_ref(item)})
    changes.sort(key=lambda e: (e["observed_at"], e["id"]), reverse=True)
    # Public candidate history enables catch-up between browser visits; no
    # acknowledgments or user-specific data ever enter this history.
    history = {e["id"]: e for e in old.get("emergency_history", [])
               if within(e.get("first_observed_at"), now - timedelta(days=30))}
    for alert in alerts.values():
        history.setdefault(alert["id"], {**alert, "first_observed_at": stamp})
    history = sorted(history.values(), key=lambda e: (e["first_observed_at"], e["id"]), reverse=True)[:500]
    return {"schema_version": "1.0", "records": records, "changes": changes[:500],
            "cves": groups, "emergency_candidates": list(alerts.values()), "emergency_history": history}

def metrics(items, health, recovery):
    delays = sorted(v for i in items if not i.get("archived_carryover")
                    for v in [i.get("publication_to_collection_seconds")]
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and v >= 0)
    def percentile(p):
        return delays[max(0, math.ceil(len(delays)*p)-1)] if delays else None
    return {"sources_total": len(health),
            "sources_checked": sum(h.get("status") in CHECKED for h in health.values()),
            "sources_degraded": sum(h.get("status") not in CHECKED for h in health.values()),
            "fallback_required": len(recovery.get("fallback_required") or []),
            "publication_delay_sample_count": len(delays),
            "publication_delay_p50_seconds": percentile(.5),
            "publication_delay_p95_seconds": percentile(.95)}
