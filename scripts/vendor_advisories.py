"""Public PHP repository advisories; independent of news and KEV."""
import hashlib
import logging
from datetime import datetime, timezone, timedelta

import requests
import enrich

PHP_URL = "https://api.github.com/repos/php/php-src/security-advisories"
NAME = "PHP Security Advisories"
log = logging.getLogger("vulnwire-vendor")


def _date(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def php_item(advisory):
    """Normalize only published advisories and retain vendor-supplied facts."""
    ghsa = advisory.get("ghsa_id")
    url = advisory.get("html_url")
    published = advisory.get("published_at")
    if not (ghsa and url and published) or advisory.get("state") not in (None, "published"):
        return None
    if advisory.get("withdrawn_at"):
        return None
    title = "PHP — " + (advisory.get("summary") or ghsa)
    description = advisory.get("description") or ""
    cve = advisory.get("cve_id")
    cves = ([cve] if cve else []) + [
        x["value"] for x in (advisory.get("identifiers") or [])
        if x.get("type") == "CVE" and x.get("value")
    ]
    cves = list(dict.fromkeys(cves + enrich.extract_cves(title)))
    rating = (advisory.get("severity") or "").title() or None
    cvss_data = advisory.get("cvss_severities") or {}
    cvss = cvss_data.get("cvss_v4") or {}
    if cvss.get("score") is None:
        cvss = cvss_data.get("cvss_v3") or advisory.get("cvss") or {}
    score = cvss.get("score")
    vector = cvss.get("vector_string")
    affected = []
    fixed = []
    components = []
    for vuln in advisory.get("vulnerabilities") or []:
        component = (vuln.get("package") or {}).get("name")
        if component and component not in components:
            components.append(component)
        if vuln.get("vulnerable_version_range"):
            affected.append(vuln["vulnerable_version_range"])
        patch = vuln.get("patched_versions") or vuln.get("first_patched_version")
        if isinstance(patch, dict):
            patch = patch.get("identifier")
        if patch:
            fixed.append(str(patch))
    product = "PHP" + (": " + ", ".join(components) if components else "")
    impact = enrich.classify_impact(title + " " + description)
    candidate = rating == "Critical" or impact in ("Remote Code Execution", "Authentication Bypass", "Command Injection")
    return {
        "id": hashlib.sha1(url.encode()).hexdigest()[:12],
        "type": "news",
        "source_type": "vendor_research",
        "source": NAME,
        "title": title,
        "url": url,
        "published": published,
        "updated_at": advisory.get("updated_at"),
        "ghsa_id": ghsa,
        "categories": ["vulnerabilities"],
        "cve_ids": cves,
        "impact_type": impact,
        "threat_actors": [],
        "investigation_candidate": candidate,
        "enrichment_status": "primary_advisory",
        "badges": {
            "active_exploitation": False,
            "exploitation_status": "unknown",
            "cvss_score": score,
            "cvss_rating": rating,
            "cvss_version": vector.split("/")[0].replace("CVSS:", "") if vector else None,
            "priority_label": "Investigation required" if candidate else None,
            "epss_score": None,
        },
        "impact": {
            "affected_versions": "; ".join(dict.fromkeys(affected)) or "See vendor advisory for affected versions.",
            "fixed_versions": "; ".join(dict.fromkeys(fixed)) or "See vendor advisory for fixed versions.",
            "how_to_check": "Inventory the specific PHP runtime and affected component; verify configuration, reachable application paths, and vendor package fixes.",
        },
        "w5h": {
            "who_impacted": "Deployments of the affected PHP component",
            "what_impacted": product,
            "when": published[:10],
            "technology": product + (" (" + ", ".join(cves) + ")" if cves else ""),
            "upgrade_action": "Fixed releases: " + "; ".join(dict.fromkeys(fixed)) if fixed else "Review vendor advisory for remediation.",
            "why_it_matters": "Vendor-published security advisory; verify prerequisites and exposure before escalation.",
        },
    }


def collect_php():
    now = datetime.now(timezone.utc)
    checked = now.isoformat(timespec="seconds")
    health = {"url": PHP_URL, "checked_at": checked, "status": "failed", "raw_entries": 0, "classified_entries": 0}
    try:
        response = requests.get(
            PHP_URL, params={"state": "published", "sort": "updated", "direction": "desc", "per_page": 100},
            headers={**enrich.UA, "Accept": "application/vnd.github+json"}, timeout=(4, 15),
        )
        health["http_status"] = response.status_code
        response.raise_for_status()
        advisories = response.json()
        if not isinstance(advisories, list):
            raise ValueError("Unexpected advisory response")
        health["raw_entries"] = len(advisories)
        result = []
        cutoff = now - timedelta(days=30)
        for adv in advisories:
            dates = [_date(adv.get(k)) for k in ("published_at", "updated_at")]
            if not any(d and d >= cutoff for d in dates):
                continue
            item = php_item(adv)
            if item:
                result.append(item)
        health["classified_entries"] = len(result)
        # A full page may omit relevant older entries; report coverage as partial
        # rather than pretending the entire window was exhaustively checked.
        tail = advisories[-1] if advisories else {}
        tail_date = _date(tail.get("updated_at")) or _date(tail.get("published_at"))
        truncated = len(advisories) == 100 and (tail_date is None or tail_date >= cutoff)
        health["status"] = "partial" if truncated else ("checked" if result else "checked_empty")
        if health["status"] != "partial":
            health["last_successful_check"] = checked
        return result, health
    except (requests.RequestException, ValueError, TypeError, KeyError, AttributeError) as exc:
        health["error"] = type(exc).__name__
        log.warning("PHP advisory collection failed: %s", type(exc).__name__)
        return [], health
