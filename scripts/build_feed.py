#!/usr/bin/env python3
"""
build_feed.py — merges news, CVE intel, and EPSS movers into one unified,
machine-readable endpoint: data/feed.json

This is the integration surface for downstream consumers (IR dashboards,
SOAR playbooks, chat-ops bots). It is intentionally stable:
- schema_version bumps on any breaking change
- every item carries: id, type, title, url, published, categories,
  severity/exploitation badges, structured advisory (w5h), impact_type,
  threat_actors, cve_ids, and source attribution
- sorted newest-first

Consume it at: https://<user>.github.io/<repo>/data/feed.json
"""

import json
import advisory_state
import logging
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path

FEED_SCHEMA = "1.0"
OUT = Path("data/feed.json")
SOURCES = [Path("data/news.json"), Path("data/intel.json"), Path("data/movers.json")]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vulnwire-feed")


def valid_item(item):
    if not isinstance(item, dict):
        return False
    if not any(isinstance(item.get(k), str) and item[k] for k in ("id", "cve_id")):
        return False
    for key in ("id", "type", "cve_id", "title", "source", "published", "first_seen", "date_added_to_kev"):
        if item.get(key) is not None and not isinstance(item[key], str):
            return False
    for key in ("badges", "impact", "severity", "exploit_reference"):
        if item.get(key) is not None and not isinstance(item[key], dict):
            return False
    for key in ("cve_ids", "categories"):
        if item.get(key) is not None and (not isinstance(item[key], list) or any(not isinstance(v, str) for v in item[key])):
            return False
    sources = item.get("sources")
    return sources is None or (isinstance(sources, list) and all(isinstance(v, dict) and "url" in v for v in sources))


def load_payload(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or not isinstance(data.get("items"), list) or any(not valid_item(i) for i in data["items"]):
            raise ValueError("invalid item list")
        for key in ("feed_health_details", "source_recovery", "source_registry", "feed_health"):
            if key in data and not isinstance(data[key], dict):
                raise ValueError("invalid metadata object")
        if any(not isinstance(v, dict) for v in data.get("feed_health_details", {}).values()):
            raise ValueError("invalid source status")
        return data
    except (OSError, ValueError):
        log.warning("Could not load %s — unavailable", path)
        return {}


def age_hours(value, now):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        age = (now - dt).total_seconds() / 3600
        return round(age, 3) if age >= -5 / 60 else None
    except (ValueError, TypeError):
        return None


def component_health(payload, outcome, now, maximum_age):
    age = age_hours(payload.get("generated_at"), now)
    if not payload or age is None:
        status = "unavailable"
    elif outcome in ("failure", "cancelled", "skipped"):
        status = "degraded"
    elif age > maximum_age:
        status = "stale"
    else:
        status = "checked" if outcome == "success" else "timestamp_only"
    return {"status": status, "step_outcome": outcome or "unknown", "generated_at": payload.get("generated_at"),
            "source_run_id": payload.get("source_run_id"), "age_hours": age}



def normalize(item: dict) -> dict:
    """Intel items use cve_id as id and sources[] for url; flatten to the
    common shape so consumers handle exactly one schema."""
    out = dict(item)
    if "id" not in out and out.get("cve_id"):
        out["id"] = out["cve_id"]
    if out.get("cve_id"):
        out.setdefault("type", "cve")
        out.setdefault("cve_ids", [out["cve_id"]])
    if "url" not in out and out.get("sources"):
        nvd = next((s["url"] for s in out["sources"] if s.get("name") == "NVD"), None)
        out["url"] = nvd or out["sources"][0].get("url")
    if "source" not in out and out.get("sources"):
        out["source"] = out["sources"][0].get("name", "Unknown")
    if out.get("type") == "epss_mover" and isinstance(out.get("severity"), dict):
        severity = out["severity"]
        if severity.get("cvss_score") is not None:
            out["badges"] = {**(out.get("badges") or {}), "cvss_score": severity["cvss_score"],
                             "cvss_rating": severity.get("rating"), "cvss_version": severity.get("cvss_version")}
    out.setdefault("categories", ["vulnerabilities"])
    if "published" not in out:
        out["published"] = out.get("date_added_to_kev") or out.get("first_seen")
    return out


def watch_summary(feed, now, limit=50):
    """Bounded public delta/health view for low-bandwidth monitor triage."""
    advisory = feed.get("advisory_intelligence", {})
    changes = advisory.get("changes", [])
    recent = []
    cutoff = now - timedelta(hours=72)
    def recent_date(value):
        # KEV additions and some disclosures are date-only. Include the entire
        # boundary calendar day conservatively; exact time remains unknown.
        parsed = advisory_state.timestamp(value)
        return bool(parsed and (parsed >= cutoff if parsed.tzinfo else
                                len(value) == 10 and parsed.date() >= cutoff.date()))
    for item in feed.get("items", []):
        if not (advisory_state.eligible(item) and
                (item.get("investigation_candidate") or item.get("type") in ("cve", "epss_mover"))):
            continue
        if not any(recent_date(item.get(field)) for field in ("first_seen", "published")):
            continue
        recent.append({k: item.get(k) for k in ("id", "type", "title", "source", "url", "published",
                                              "first_seen", "cve_ids", "archived_carryover")})
    recent.sort(key=lambda i: i.get("first_seen") or i.get("published") or "", reverse=True)
    # Select explicit public metadata rather than copying full records or analysis.
    change_refs = [{k: e.get(k) for k in ("id", "record_id", "observed_at", "changed_fields",
                                        "cve_ids", "title", "source", "url")} for e in changes[:limit]]
    recovery = feed.get("source_recovery") or {}
    return {"schema_version": "1.0", "kind": "bounded_watch_summary",
            **{k: feed.get(k) for k in ("generated_at", "source_run_id", "item_count", "component_health",
                                      "news_generated_at", "intel_generated_at", "movers_generated_at",
                                      "reliability_metrics", "feed_health_details", "source_registry")},
            "source_recovery": {k: recovery.get(k) for k in ("fallback_required", "alternatives_active", "sources")},
            "change_count": len(changes), "changes_truncated": len(changes) > limit,
            "recent_changes": change_refs, "recent_leads_window_hours": 72,
            "recent_lead_count": len(recent), "recent_leads_truncated": len(recent) > limit,
            "recent_leads": recent[:limit],
            "current_emergency_candidates": advisory.get("emergency_candidates", []),
            "limitations": "Metadata and leads only; not complete coverage, verified exploitation, or notification receipt. Consult original sources/full feed for material details."}


def main() -> None:
    now = datetime.now(timezone.utc)
    payloads = [load_payload(path) for path in SOURCES]
    news_metadata = payloads[0]
    components = {name: component_health(payload, os.environ.get(env), now, limit)
                  for name, payload, env, limit in zip(("news", "intel", "movers"), payloads,
                      ("NEWS_OUTCOME", "INTEL_OUTCOME", "MOVERS_OUTCOME"), (4, 4, 30))}
    # A collector can succeed as a process but report degraded per-source coverage.
    if components["news"]["status"] == "checked" and (news_metadata.get("source_recovery", {}).get("fallback_required") or
            any(h.get("status") not in ("checked", "checked_empty", "checked_filtered") for h in news_metadata.get("feed_health_details", {}).values())):
        components["news"]["status"] = "degraded"
    # Never interpret missing, corrupt, stale, or failed input as current evidence.
    # Retain prior records for that component, explicitly marked historical.
    previous = load_payload(OUT) if OUT.exists() else {}
    if OUT.exists() and not previous:
        raise ValueError("Prior unified feed invalid; refusing to reset evidence history")
    items, seen = [], set()
    def component(item):
        return {"cve": "intel", "epss_mover": "movers"}.get(item.get("type"), "news")
    def add(item):
        key = (item.get("type"), item.get("id") or item.get("title"))
        if key not in seen:
            seen.add(key)
            items.append(item)
    for name, payload in zip(("news", "intel", "movers"), payloads):
        info = components[name]
        historical = info["status"] in ("unavailable", "stale") or info["step_outcome"] in ("failure", "cancelled", "skipped")
        if historical:
            prior_items = [i for i in previous.get("items", []) if component(i) == name]
            current_items = [] if info["status"] == "unavailable" else [normalize(i) for i in payload.get("items", [])]
            for item in prior_items + current_items:
                add({**item, "archived_carryover": True})
            info["fallback"] = "historical" if prior_items or current_items else "no_usable_history"
        else:
            for raw in payload.get("items", []):
                add(normalize(raw))
    if all(info["status"] == "unavailable" for info in components.values()):
        raise ValueError("All components unavailable; preserving last published snapshot")
    items.sort(key=lambda i: i.get("published") or "", reverse=True)
    health = news_metadata.get("feed_health_details", {})
    recovery = news_metadata.get("source_recovery", {})
    advisory = advisory_state.build_state(items, previous, components, health, now)
    reliability = advisory_state.metrics(items, health, recovery)
    # Atomic replacement: consumers never receive a partially written JSON file.
    temporary = OUT.with_suffix(".tmp")
    feed = {
        "schema_version": FEED_SCHEMA,
        "generated_at": now.isoformat(timespec="seconds"),
        "source_run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "item_count": len(items),
        "news_generated_at": news_metadata.get("generated_at"),
        "intel_generated_at": payloads[1].get("generated_at"),
        "movers_generated_at": payloads[2].get("generated_at"),
        "component_health": components,
        "advisory_intelligence": advisory,
        "reliability_metrics": reliability,
        "source_registry": news_metadata.get("source_registry", {}),
        "source_recovery": news_metadata.get("source_recovery", {}),
        "feed_health": news_metadata.get("feed_health", {}),
        "feed_health_details": news_metadata.get("feed_health_details", {}),
        "items": items,
    }
    temporary.write_text(json.dumps(feed, indent=2))
    summary = OUT.with_name("watch_summary.json")
    summary_temporary = summary.with_suffix(".tmp")
    summary_temporary.write_text(json.dumps(watch_summary(feed, now), separators=(",", ":")))
    temporary.replace(OUT)
    summary_temporary.replace(summary)
    log.info("Unified feed: %d items -> %s", len(items), OUT)


if __name__ == "__main__":
    main()

