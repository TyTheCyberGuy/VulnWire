"""Conservative publisher-advertised RSS recovery. Never edits collector code.
Only public HTTPS on an explicitly configured publisher hostname is probed.
"""
import ipaddress
import socket
from datetime import datetime, timezone, timedelta
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

import requests

GOOD = {"checked", "checked_empty", "checked_filtered"}
HARD = {"failed", "invalid_feed", "partial"}
MAX_PROBES = 4
MAX_CANDIDATES = 2
AUDIT_LIMIT = 200
UA = "VulnWire/1.0 (public syndication; respect publisher robots rules)"


def date(value):
    try:
        d = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return d if d.tzinfo is not None else None
    except (ValueError, TypeError):
        return None


def host(url):
    try:
        u = urlsplit(url)
        if u.scheme != "https" or u.username or u.password or u.port not in (None, 443):
            return None
        return u.hostname
    except ValueError:
        return None


def safe_url(url, allowed):
    h = host(url)
    if not h or h not in allowed:
        return False
    try:
        addresses = socket.getaddrinfo(h, 443, type=socket.SOCK_STREAM)
        return bool(addresses) and all(ipaddress.ip_address(x[4][0]).is_global for x in addresses)
    except (OSError, ValueError):
        return False


def public_fetch(url, allowed, limit=4_000_000):
    if not safe_url(url, allowed):
        raise ValueError("unapproved or nonpublic host")
    # No redirects, cookies, auth, environment proxy credentials or secret headers.
    with requests.Session() as session:
        session.trust_env = False
        with session.get(url, headers={"User-Agent": UA}, timeout=(4, 8), allow_redirects=False, stream=True) as r:
            if r.status_code != 200:
                raise ValueError("HTTP " + str(r.status_code))
            content = bytearray()
            for chunk in r.iter_content(16384):
                content.extend(chunk)
                if len(content) > limit:
                    raise ValueError("response too large")
            # collect_feed consumes a requests.Response, not the network connection.
            result = requests.Response()
            result.status_code = r.status_code
            result.url = url
            result.headers = r.headers.copy()
            result._content = bytes(content)
            return result


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.feeds = []
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "link" and "alternate" in (a.get("rel") or "").lower().split() and (a.get("type") or "").lower() in ("application/rss+xml", "application/atom+xml") and a.get("href"):
            self.feeds.append(a["href"])


def discover(page):
    h = host(page)
    if not h:
        return [], "no approved HTTPS publisher page"
    allowed = {h}
    try:
        robots_url = urlunsplit(("https", h, "/robots.txt", "", ""))
        try:
            robots = public_fetch(robots_url, allowed, 256_000)
        except ValueError as e:
            if str(e) != "HTTP 404":
                raise
            robots = None
        rules = RobotFileParser()
        rules.parse(robots.content.decode("utf-8", "replace").splitlines() if robots is not None else [])
        if not rules.can_fetch(UA, page):
            return [], "publisher disallows automated page retrieval"
        response = public_fetch(page, allowed, 2_000_000)
        parser = Links()
        parser.feed(response.content.decode("utf-8", "replace"))
        candidates = []
        for path in parser.feeds:
            url = urljoin(page, path)
            if host(url) == h and rules.can_fetch(UA, url) and url not in candidates:
                candidates.append(url)
        return candidates[:MAX_CANDIDATES], "publisher-advertised alternatives" if candidates else "no same-host RSS/Atom advertised"
    except (requests.RequestException, ValueError, OSError) as exc:
        return [], "publisher page unavailable or not permitted: " + str(exc)[:120]


def healthy_candidate(detail, items, page, now, known_urls, require_overlap):
    latest = date(detail.get("latest_published"))
    if detail.get("status") not in GOOD or detail.get("raw_entries", 0) < 2 or not latest or detail.get("publication_freshness_unknown") or not (now - timedelta(days=30) <= latest <= now):
        return False
    # Only use same-publisher links; a generic syndication redirect is not evidence.
    links = {i.get("url") for i in items if host(i.get("url") or "") == host(page)}
    return len(links) >= 2 and (not require_overlap or bool(links & known_urls))


def reconcile(name, base_url, page, base_detail, base_items, prior, now, discover_fn, probe_fn, known_urls, primary=False, manual=False, permitted=True):
    """Probe approved pages only. Persist probation/failures in generated JSON.
    Primary advisory failures never auto-switch to general blog syndication.
    Base URL remains immutable and is rechecked every run; rollback is automatic.
    """
    stamp = now.isoformat(timespec="seconds")
    old = dict(prior or {})
    state = dict(old)
    state.update({"base_url": base_url, "publisher_page": page, "last_observed": stamp})
    hard = manual or base_detail.get("status") in HARD
    degraded = hard or base_detail.get("content_stale") or base_detail.get("publication_freshness_unknown")
    state["failure_streak"] = int(old.get("failure_streak", 0)) + 1 if hard else 0
    state["freshness_warning"] = bool(base_detail.get("content_stale") or base_detail.get("publication_freshness_unknown"))
    events = []
    def event(kind, **fields):
        events.append({"at": stamp, "source": name, "event": kind, **fields})
    if hard and not old.get("outage_started"):
        state["outage_started"] = stamp
        event("outage_started", status=base_detail.get("status"))
    elif not hard and old.get("outage_started"):
        event("base_recovered", outage_started=old["outage_started"])
        state.pop("outage_started", None)
    if old.get("freshness_warning", False) != state["freshness_warning"]:
        event("freshness_warning" if state["freshness_warning"] else "freshness_restored")
    if not degraded:
        if old.get("active_alternative"):
            event("rollback_to_base", url=base_url)
        state.update({"active_alternative": None, "candidate": None, "candidate_passes": 0, "status": "base_checked", "fallback_required": False})
        return base_items, base_detail, state, events
    state.update({"status": "fallback_required", "fallback_required": True})
    if not permitted:
        state["reason"] = "bounded probe deferred; publisher-page check required"
        # No unchecked alternative is reported as working.
        return base_items, base_detail, state, events
    state["last_probe"] = stamp
    if not page:
        state["reason"] = "no reviewed publisher page; independent search required"
        return base_items, base_detail, state, events
    candidates, reason = discover_fn(page)
    state["reason"] = reason
    state["candidates"] = candidates
    selected = None
    for candidate in candidates:
        if candidate == base_url:
            continue
        try:
            detail, items = probe_fn(candidate, page)
        except (requests.RequestException, ValueError, OSError):
            continue
        if healthy_candidate(detail, items, page, now, known_urls, require_overlap=not manual):
            selected = candidate, detail, [i for i in items if host(i.get("url") or "") == host(page)]
            break
    if selected is None:
        if old.get("active_alternative"):
            event("alternative_failed", url=old["active_alternative"])
        state.update({"candidate": None, "candidate_passes": 0, "active_alternative": None})
        return base_items, base_detail, state, events
    candidate, detail, items = selected
    # Distinct executions, not two fetches of the same URL in one run.
    previous_probe = date(old.get("last_probe"))
    consecutive = old.get("candidate") == candidate and previous_probe and now - previous_probe >= timedelta(minutes=15) and now - previous_probe <= timedelta(days=3)
    passes = int(old.get("candidate_passes", 0)) + 1 if consecutive else 1
    state.update({"candidate": candidate, "candidate_passes": passes, "candidate_latest": detail.get("latest_published")})
    if old.get("candidate") != candidate:
        event("candidate_discovered", url=candidate)
    # Never replace a working RSS just because it has older/unknown dates.
    # Never auto-promote a primary advisory feed to a possibly narrower blog.
    if hard and not primary and passes >= 2:
        if old.get("active_alternative") != candidate:
            event("alternative_activated", url=candidate, original=base_url)
        state.update({"active_alternative": candidate, "status": "alternative_checked", "fallback_required": bool(detail.get("content_stale") or detail.get("publication_freshness_unknown"))})
        detail = {**detail, "original_url": base_url, "coverage_note": "publisher-advertised alternative; historical coverage not guaranteed"}
        return base_items + items, detail, state, events
    state["status"] = "candidate_probation" if hard else "supplemental_candidate"
    state["active_alternative"] = None
    # Don't publish unpromoted alternate items: independent threat watch verifies them.
    return base_items, base_detail, state, events


def summary(states, events):
    return {"sources": states, "audit": events[-AUDIT_LIMIT:],
            "fallback_required": sorted(n for n, s in states.items() if s.get("fallback_required")),
            "alternatives_active": sorted(n for n, s in states.items() if s.get("status") == "alternative_checked")}
