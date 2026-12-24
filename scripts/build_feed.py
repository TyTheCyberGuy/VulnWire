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
from datetime import datetime, timezone
from pathlib import Path

FEED_SCHEMA = "1.0"
OUT = Path("data/feed.json")
SOURCES = [Path("data/news.json"), Path("data/intel.json"), Path("data/movers.json")]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vulnwire-feed")


def load_payload(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or not isinstance(data.get("items"), list) or any(not isinstance(i, dict) for i in data["items"]):
            raise ValueError("invalid item list")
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


def main() -> None:
    now = datetime.now(timezone.utc)
    payloads = [load_payload(path) for path in SOURCES]
    items, seen = [], set()
    for payload in payloads:
        for raw in payload.get("items", []):
            item = normalize(raw)
            key = (item.get("type"), item.get("id") or item.get("title"))
            if key in seen:
                continue
            seen.add(key)
            items.append(item)

    items.sort(key=lambda i: i.get("published") or "", reverse=True)

    news_metadata = payloads[0]
    components = {name: component_health(payload, os.environ.get(env), now, limit)
                  for name, payload, env, limit in zip(("news", "intel", "movers"), payloads,
                      ("NEWS_OUTCOME", "INTEL_OUTCOME", "MOVERS_OUTCOME"), (4, 4, 30))}
    # A collector can succeed as a process but report degraded per-source coverage.
    if components["news"]["status"] == "checked" and (news_metadata.get("source_recovery", {}).get("fallback_required") or
            any(h.get("status") not in ("checked", "checked_empty", "checked_filtered") for h in news_metadata.get("feed_health_details", {}).values())):
        components["news"]["status"] = "degraded"
    # Compare against the last published snapshot; public facts only.
    previous = load_payload(OUT) if OUT.exists() else {}
    health = news_metadata.get("feed_health_details", {})
    recovery = news_metadata.get("source_recovery", {})
    advisory = advisory_state.build_state(items, previous, components, health, now)
    reliability = advisory_state.metrics(items, health, recovery)
    # Atomic replacement: consumers never receive a partially written JSON file.
    temporary = OUT.with_suffix(".tmp")
    temporary.write_text(json.dumps({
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
    }, indent=2))
    temporary.replace(OUT)
    log.info("Unified feed: %d items -> %s", len(items), OUT)


if __name__ == "__main__":
    main()

