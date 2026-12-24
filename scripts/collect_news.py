#!/usr/bin/env python3
"""
collect_news.py - VulnWire news collector (no paid APIs)

Pulls cybersecurity news from public RSS feeds, classifies each article into
categories (data breaches, ransomware, vulnerabilities, cyber insurance),
fetches the full article text where possible, and synthesizes a fact-dense
ANALYSIS plus badges (active exploitation / CVSS / priority), IMPACT & SCOPE,
CVE cross-references, and a structured W5H intel brief. Writes data/news.json.

Everything is free and deterministic. No API keys required.

Deduplication: items are deduped by URL hash AND normalized title across ALL
feeds. The highest-priority version (KEV > EPSS > CVSS > date) is kept when
the same story appears in multiple outlets.

Ad / noise filtering: items are dropped if they match ad/promo signals
(no CVE, no security keyword, short title, commercial-only language).
"""

import hashlib
import html
import json
import logging
import os
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path

import feedparser
import requests

import enrich
import guidance
import vendor_advisories
import source_recovery
import public_urls

OUTPUT_PATH = Path("data/news.json")
SCHEMA_VERSION = "3.3"

MAX_PER_FEED = int(os.environ.get("VULNWIRE_MAX_PER_FEED", "15"))
MAX_RECENT_PER_FEED = max(MAX_PER_FEED, int(os.environ.get("VULNWIRE_MAX_RECENT_PER_FEED", "500")))
FETCH_ARTICLES = os.environ.get("VULNWIRE_FETCH_ARTICLES", "false").lower() == "true"
# Always preserve promising headlines, and enrich a bounded number even when
# broad article retrieval is disabled. This is a discovery signal, not a verdict.
LEAD_RE = re.compile(r"\b(?:critical|rce|remote (?:code|command) execution|command injection|authentication bypass|zero[- ]day|actively exploited|active exploitation|emergency patch|security release)\b", re.I)
ARTICLE_BUDGET = max(0, int(os.environ.get("VULNWIRE_PRIORITY_ARTICLE_BUDGET", "12")))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vulnwire-news")

FEEDS = [
    # Security news media
    {"name": "The Hacker News",            "url": "https://feeds.feedburner.com/TheHackersNews",                                    "source_type": "news"},
    {"name": "BleepingComputer",           "url": "https://www.bleepingcomputer.com/feed/",                                         "source_type": "news"},
    {"name": "Krebs on Security",          "url": "https://krebsonsecurity.com/feed/",                                              "source_type": "news"},
    {"name": "Dark Reading",               "url": "https://www.darkreading.com/rss.xml",                                        "source_type": "news"},
    {"name": "SecurityWeek",               "url": "https://www.securityweek.com/feed/",                                             "source_type": "news"},
    {"name": "The Record",                 "url": "https://therecord.media/feed/",                                                  "source_type": "news"},
    {"name": "Ars Technica Security",      "url": "https://arstechnica.com/tag/security/feed/",                                     "source_type": "news"},
    {"name": "Security Affairs",           "url": "http://securityaffairs.co/wordpress/feed",                                       "source_type": "news"},
    {"name": "Graham Cluley",              "url": "https://www.grahamcluley.com/feed/",                                             "source_type": "news"},
    {"name": "Infosecurity Magazine",      "url": "http://www.infosecurity-magazine.com/rss/news/",                                 "source_type": "news"},
    {"name": "Schneier on Security",       "url": "https://www.schneier.com/blog/atom.xml",                                         "source_type": "news"},
    {"name": "Troy Hunt",                  "url": "https://www.troyhunt.com/rss/",                                                  "source_type": "news"},
    # Insurance industry
    {"name": "Insurance Journal",          "url": "https://www.insurancejournal.com/rss/news/national/",                            "source_type": "news"},
    {"name": "Reinsurance News",           "url": "https://www.reinsurancene.ws/feed/",                                             "source_type": "news"},
    # Vendor / first-party research
    {"name": "Tenable Research",           "url": "https://www.tenable.com/blog/feed",                                             "source_type": "vendor_research"},
    {"name": "Wiz Research",               "url": "https://www.wiz.io/feed/rss.xml",                                               "source_type": "vendor_research"},
    {"name": "Unit 42 (Palo Alto)",        "url": "https://unit42.paloaltonetworks.com/feed/",                                      "source_type": "vendor_research"},
    {"name": "Cisco Talos",                "url": "https://blog.talosintelligence.com/rss/",                                        "source_type": "vendor_research"},
    {"name": "Google Project Zero",        "url": "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss",             "source_type": "vendor_research"},
    {"name": "Check Point Research",       "url": "https://research.checkpoint.com/feed/",                                          "source_type": "vendor_research"},
    {"name": "SentinelOne Labs",           "url": "https://www.sentinelone.com/labs/feed/",                                         "source_type": "vendor_research"},
    {"name": "Qualys Blog",                "url": "https://blog.qualys.com/feed",                                                   "source_type": "vendor_research"},
    {"name": "Microsoft Security Blog",    "url": "https://www.microsoft.com/security/blog/feed/",                                  "source_type": "vendor_research"},
    {"name": "watchTowr Labs",             "url": "https://labs.watchtowr.com/rss/",                                                "source_type": "vendor_research"},
    {"name": "ZDI Published Advisories",   "url": "https://www.zerodayinitiative.com/rss/published/",                               "source_type": "vendor_research"},
    {"name": "Crowdstrike Threat Research","url": "https://www.crowdstrike.com/en-us/blog/feed",           "source_type": "vendor_research"},
    {"name": "Recorded Future Research","url": "https://www.recordedfuture.com/feed",            "source_type": "vendor_research"},
    {"name": "Mandiant",                   "url": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",                                "source_type": "vendor_research"},
    {"name": "Bitdefender Labs",           "url": "https://www.bitdefender.com/blog/api/rss/labs/",                                 "source_type": "vendor_research"},
    {"name": "EclecticIQ",                 "url": "https://blog.eclecticiq.com/rss.xml",                                            "source_type": "vendor_research"},
    {"name": "Malwarebytes Labs",          "url": "https://blog.malwarebytes.com/feed/",                                            "source_type": "vendor_research"},
    {"name": "SecureList (Kaspersky)",     "url": "https://securelist.com/feed/",                                                   "source_type": "vendor_research"},
    {"name": "Proofpoint",                 "url": "https://www.proofpoint.com/us/rss.xml",                                          "source_type": "vendor_research"},
    {"name": "Fortinet Threat Research",   "url": "https://feeds.fortinet.com/fortinet/blog/threat-research",                      "source_type": "vendor_research"},
    {"name": "Trend Micro",                "url": "https://feeds.feedburner.com/TrendMicroResearch",                           "source_type": "vendor_research"},
    {"name": "VirusTotal Blog",            "url": "https://blog.virustotal.com/feeds/posts/default",                                "source_type": "vendor_research"},
    {"name": "Intezer",                    "url": "https://research.intezer.com/blog/index.xml",                                             "source_type": "vendor_research"},
    {"name": "Cofense",                    "url": "https://cofense.com/feed/",                                                      "source_type": "vendor_research"},
    {"name": "SpecterOps",                 "url": "https://specterops.io/feed/",                                               "source_type": "vendor_research"},
    {"name": "Quarkslab",                  "url": "https://blog.quarkslab.com/feeds/all.rss.xml",                                   "source_type": "vendor_research"},
    {"name": "Sophos X-Ops Threat Research",                "url": "https://www.sophos.com/en-us/category/threat-research/feed",        "source_type": "vendor_research"},
    {"name": "Google Online Security",     "url": "https://googleonlinesecurity.blogspot.com/atom.xml",                             "source_type": "vendor_research"},
    {"name": "Broadcom Symantec",          "url": "https://sed-cms.broadcom.com/rss/v1/blogs/rss.xml",                              "source_type": "vendor_research"},
    {"name": "Cloudflare Security",        "url": "https://blog.cloudflare.com/tag/security/rss",                                   "source_type": "vendor_research"},
    {"name": "0patch Blog",                "url": "https://blog.0patch.com/feeds/posts/default",                                    "source_type": "vendor_research"},
    {"name": "Virus Bulletin",             "url": "https://www.virusbulletin.com/rss",                                              "source_type": "vendor_research"},
    # Primary advisory subscriptions documented by the vendors themselves.
    {"name": "PHP Release Announcements", "url": "https://news-web.php.net/group.php?format=rss&group=php.announce", "source_type": "vendor_research", "primary": True},
    {"name": "Microsoft Security Update Guide", "url": "https://api.msrc.microsoft.com/update-guide/rss", "source_type": "vendor_research", "primary": True},
    {"name": "Cisco PSIRT", "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "source_type": "vendor_research", "primary": True},
    {"name": "Fortinet PSIRT", "url": "https://fortiguard.fortinet.com/rss/ir.xml", "source_type": "vendor_research", "primary": True},
    {"name": "AWS Security Bulletins", "url": "https://aws.amazon.com/security/security-bulletins/rss/feed/", "source_type": "vendor_research", "primary": True},
    {"name": "Ubuntu Security Notices", "url": "https://ubuntu.com/security/notices/rss.xml", "source_type": "vendor_research", "primary": True},
    {"name": "Red Hat Security Advisories", "url": "https://access.redhat.com/security/data/metrics/rhsa.rss", "source_type": "vendor_research", "primary": True},
    {"name": "Oracle Security Alerts", "url": "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml", "source_type": "vendor_research", "primary": True},
    {"name": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/", "source_type": "news"},
    {"name": "PortSwigger Research", "url": "https://portswigger.net/research/rss", "source_type": "vendor_research"},
    {"name": "Rapid7 Research", "url": "https://www.rapid7.com/blog/rss/", "source_type": "vendor_research"},
    {"name": "Huntress Research", "url": "https://www.huntress.com/blog/rss.xml", "source_type": "vendor_research"},
    # Government / community advisories
    {"name": "CISA Advisories",            "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",                          "source_type": "gov_advisory"},
    {"name": "SANS ISC",                   "url": "https://isc.sans.edu/rssfeed_full.xml",                                          "source_type": "gov_advisory"},
    {"name": "CIS Advisories",             "url": "https://www.cisecurity.org/feed/advisories",                                     "source_type": "gov_advisory"},
    {"name": "NIST Cybersecurity",         "url": "https://www.nist.gov/blogs/cybersecurity-insights/rss.xml",                      "source_type": "gov_advisory"},
    {"name": "US-CERT Alerts",             "url": "https://us-cert.cisa.gov/ncas/alerts.xml",                                       "source_type": "gov_advisory"},
    {"name": "US-CERT Current Activity",   "url": "https://us-cert.cisa.gov/ncas/current-activity.xml",                             "source_type": "gov_advisory"},
    {"name": "US-CERT Analysis Reports",   "url": "https://us-cert.cisa.gov/ncas/analysis-reports.xml",                             "source_type": "gov_advisory"},
]

# Keep discontinued, consolidated, or inaccessible endpoints visible. These
# records are NOT successfully checked RSS sources. A downstream consumer can
# independently search the publisher's public page; no scraping/access bypass.
SOURCE_REGISTRY = {
    "HackerOne": {"status": "manual", "url": "https://www.hackerone.com/blog", "reason": "Old and candidate RSS endpoints returned 404; direct public publisher-page check required."},
    "Horizon3 Attack Research": {"status": "manual", "url": "https://horizon3.ai/", "reason": "RSS access returned HTTP 403; use public publisher-page search, do not bypass controls."},
    "IBM Security Intelligence": {"status": "manual", "url": "https://www.ibm.com/think/topics/cybersecurity", "reason": "Old feed failed; candidate URLs redirected to HTML. Check IBM public X-Force research separately."},
    "Digital Shadows": {"status": "manual", "url": "https://reliaquest.com/blog", "reason": "Acquired by ReliaQuest; candidate successor feeds returned 404. Check successor research page; not equivalent full coverage."},
    "Anomali": {"status": "manual", "url": "https://www.anomali.com/blog", "reason": "RSS redirected to HTML or returned 404; check the public blog."},
    "Fox-IT": {"status": "manual", "url": "https://www.nccgroup.com/research/", "reason": "Old Fox-IT feed returned 404; NCC Group candidate feeds returned HTML/404. Check parent research page and public Fox-IT advisories."},
    "Microsoft MSRC blog": {"status": "manual", "url": "https://www.microsoft.com/en-us/msrc/blog", "reason": "Legacy and candidate blog RSS redirect to HTML. Microsoft Security Update Guide is a verified independent primary advisory feed; blog coverage needs separate checks."},
    "Recorded Future Vuln Mgmt": {"status": "consolidated", "replacement": "Recorded Future Research", "reason": "Both former category feeds returned 404; one publisher-wide feed is the verified alternative; exact category coverage is not guaranteed."},
    "Recorded Future Threat Intel": {"status": "consolidated", "replacement": "Recorded Future Research", "reason": "Consolidated with the publisher-wide feed; category coverage is not guaranteed."},
    "Secureworks": {"status": "consolidated", "replacement": "Sophos X-Ops Threat Research", "reason": "Secureworks was acquired by Sophos and CTU joined X-Ops. Successor threat-research RSS verified; historical coverage may differ."},
}

# These active feeds may have older publications or missing dates. Downstream
# consumers should compare against the official publication page rather than
# assume a working RSS endpoint is fresh.
SOURCE_PUBLICATION_PAGES = {
    "PHP Release Announcements": "https://www.php.net/",
    "Mandiant": "https://cloud.google.com/blog/topics/threat-intelligence",
    "Crowdstrike Threat Research": "https://www.crowdstrike.com/en-us/blog/",
    "Trend Micro": "https://www.trendmicro.com/en_us/research.html",
    "Intezer": "https://research.intezer.com/blog/",
    "Oracle Security Alerts": "https://www.oracle.com/security-alerts/",
    "Fortinet PSIRT": "https://fortiguard.fortinet.com/psirt",
    "Bitdefender Labs": "https://www.bitdefender.com/en-us/blog/labs/",
    "SentinelOne Labs": "https://www.sentinelone.com/labs/",
    "Google Online Security": "https://security.googleblog.com/",
}

# Reviewed exact title/link mismatch, verified against both official Oracle
# advisory pages on 2026-12-23. Do not guess URLs for other titles.
REVIEWED_LINK_CORRECTIONS = {
    ("Oracle Security Alerts",
     "Oracle Critical Security Patch Update Advisory - December 2026",
     "https://www.oracle.com/security-alerts/cspunov2026.html"):
        "https://www.oracle.com/security-alerts/cspudec2026.html",
}

CATEGORY_KEYWORDS = {
    "data_breaches": [
        "data breach", "breach", "leak", "leaked", "exposed", "exposure",
        "stolen data", "records exposed", "database exposed", "compromised",
        "exfiltrat", "personal information", "pii", "credential",
    ],
    "ransomware": [
        "ransomware", "ransom", "extortion", "encrypted files", "lockbit",
        "blackcat", "alphv", "clop", "double extortion", "data-leak site",
        "ryuk", "conti", "akira", "royal", "medusa", "play ransomware",
        "rhysida", "hunters international", "inc ransom",
    ],
    "vulnerabilities": [
        "vulnerability", "vulnerabilities", "cve-", "zero-day", "zero day",
        "exploit", "flaw", "rce", "remote code execution", "patch",
        "privilege escalation", "buffer overflow", "sql injection",
        "authentication bypass", "0-day", "unauthenticated",
    ],
    "zero_day": [
        "zero-day", "zero day", "0-day", "0day", "no patch available",
        "unpatched vulnerability", "before a patch", "prior to patch availability",
        "actively exploited before patch",
    ],
    "financial_services": [
        "financial services", "bank", "banking", "fintech", "credit union",
        "retirement", "401(k)", "401k", "pension", "annuit", "private wealth",
        "wealth management", "asset management", "brokerage", "broker-dealer",
        "employee benefits", "payroll", "finra", "sec ", "nydfs", "glba",
        "investment firm", "hedge fund", "mutual fund", "insurance", "insurer",
    ],
    "cyber_insurance": [
        "cyber insurance", "cyber-insurance", "insurer", "insurance",
        "underwriting", "premium", "policyholder", "coverage", "reinsurance",
        "insurance broker", "brokerage", "claims", "loss ratio", "actuar",
        "cyber policy", "cyber cover", "cat bond", "silent cyber",
    ],
}

INSURANCE_REQUIRED_TERMS = [
    "insurance", "insurer", "underwriting", "premium", "policyholder",
    "reinsurance", "brokerage", "broker", "coverage", "cyber policy",
    "loss ratio", "actuar", "cat bond", "silent cyber", "claims",
]

AD_SIGNALS_RE = re.compile(
    r"\b(sponsored|advertisement|affiliate|deal of the day|buy now|"
    r"discount|free trial|webinar|whitepaper|e-?book|download now|"
    r"register now|join us|learn more at)\b",
    re.I,
)

INTEL_SIGNALS_RE = re.compile(
    r"(CVE-\d{4}-\d+|exploit|vulnerab|breach|ransomware|malware|phish|"
    r"patch|zero.?day|threat actor|incident|attack|compromise|cisa|nvd|"
    r"authentication bypass|remote code|privilege escalation|credential)",
    re.I,
)


def is_ad_or_noise(title, summary):
    text = title + " " + summary
    if AD_SIGNALS_RE.search(text):
        return True
    if len(title.strip()) < 20 and not INTEL_SIGNALS_RE.search(text):
        return True
    noise_re = re.compile(
        r"^(join|register|attend|save the date|announcing|award|winner|"
        r"congratulations|upcoming event|live event|free guide|new guide)",
        re.I,
    )
    if noise_re.match(title.strip()) and not INTEL_SIGNALS_RE.search(text):
        return True
    return False


def clean_text(raw):
    if not raw:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", raw)
    return re.sub(r"\s+", " ", html.unescape(no_tags)).strip()


def classify(title, summary):
    text = (title + " " + summary).lower()
    cats = []
    for category, keywords in CATEGORY_KEYWORDS.items():
        if category == "cyber_insurance":
            if any(term in text for term in INSURANCE_REQUIRED_TERMS):
                cats.append(category)
            continue
        if any(kw in text for kw in keywords):
            cats.append(category)
    return cats


def make_id(url):
    return hashlib.sha1(url.encode("utf-8")).hexdigest()[:12]


def reviewed_link(source, title, url):
    return REVIEWED_LINK_CORRECTIONS.get((source, title, url), url)


def correct_previous_item(item):
    original = item.get("url")
    corrected = reviewed_link(item.get("source"), item.get("title"), original)
    if corrected == original:
        return item
    # Migrate the exact observed item so the corrected URL does not create
    # duplicate archive rows or reset the original collection timestamp.
    return {**item, "id": make_id(corrected), "url": corrected,
            "original_source_url": original}


def parse_published(entry):
    for attr in ("published_parsed", "updated_parsed"):
        val = getattr(entry, attr, None)
        if val:
            return datetime(*val[:6], tzinfo=timezone.utc).isoformat(timespec="seconds")
    return None


def normalize_title_key(title):
    t = title.lower()
    t = re.sub(r"[^a-z0-9\s]", "", t)
    t = re.sub(r"\s+", " ", t).strip()
    stopwords = {
        "the", "a", "an", "in", "on", "at", "to", "of", "and", "or", "for",
        "with", "how", "why", "what", "new", "says", "report", "analysis",
        "via", "as", "is", "are", "was", "were", "has", "have", "had", "be", "been",
    }
    words = [w for w in t.split() if w not in stopwords]
    return " ".join(words[:12])


def collect_feed(feed, health=None, previous=None, budget=None, response=None, window_days=7):
    """Preserve the list return type; populate optional diagnostics by source."""
    name = feed["name"]
    checked = datetime.now(timezone.utc).isoformat(timespec="seconds")
    detail = {"url": feed["url"], "checked_at": checked, "status": "failed", "raw_entries": 0, "classified_entries": 0}
    if health is not None:
        health[name] = detail
    previous = previous or {}
    budget = budget if budget is not None else [ARTICLE_BUDGET]
    log.info("Fetching feed: %s", name)
    try:
        resp = response if response is not None else requests.get(feed["url"], headers=enrich.UA, timeout=(4, 12))
        detail["http_status"] = resp.status_code
        detail["final_url"] = resp.url
        resp.raise_for_status()
        # Retain the original HTTP content type. With only content-location,
        # feedparser can report NonXMLContentType on otherwise valid RSS.
        headers = {k.lower(): v for k, v in resp.headers.items()}
        headers["content-location"] = resp.url
        parsed = feedparser.parse(resp.content, response_headers=headers)
        detail["raw_entries"] = len(parsed.entries)
        # Preserve the ordinary feed limit, but also examine all recent priority
        # leads and primary advisory records, regardless of feed ordering.
        observed = datetime.fromisoformat(checked)
        cutoff = observed - timedelta(days=window_days)
        reported_dates = [parse_published(e) for e in parsed.entries]
        # Publisher errors or scheduled entries must not establish current
        # freshness. Preserve their reported date separately, but treat
        # publication time as unknown and keep their investigation leads.
        dates = [d if d and datetime.fromisoformat(d) <= observed else None
                 for d in reported_dates]
        future_dates = sum(d is not None and valid is None
                           for d, valid in zip(reported_dates, dates))
        recent = []
        for i, entry in enumerate(parsed.entries):
            if i < MAX_PER_FEED:
                recent.append(i)
                continue
            date = dates[i]
            if date and datetime.fromisoformat(date) < cutoff:
                continue
            context = str(getattr(entry, "title", "")) + " " + str(getattr(entry, "summary", "") or getattr(entry, "description", ""))
            if window_days > 7 or feed.get("primary") or LEAD_RE.search(context):
                recent.append(i)
        selected = [(parsed.entries[i], dates[i], reported_dates[i])
                    for i in recent[:MAX_RECENT_PER_FEED]]
        detail["lookback_days"] = window_days
        detail["entries_examined"] = len(selected)
        detail["entry_limit_reached"] = len(parsed.entries) > len(selected)
        detail["priority_window_truncated"] = len(recent) > MAX_RECENT_PER_FEED
        detail["latest_published"] = max((d for d in dates if d), default=None)
        detail["missing_publication_dates"] = sum(d is None for d in reported_dates)
        detail["future_publication_dates"] = future_dates
        detail["publication_freshness_unknown"] = bool(future_dates or (dates and not detail["latest_published"]))
        if name in SOURCE_PUBLICATION_PAGES:
            detail["publication_page"] = SOURCE_PUBLICATION_PAGES[name]
        if not getattr(parsed, "version", ""):
            detail["status"] = "invalid_feed"
            log.warning("Invalid or non-RSS/Atom response from %s", name)
            return []
        warning = getattr(parsed, "bozo_exception", None)
        if getattr(parsed, "bozo", False):
            detail["parse_warning"] = type(warning).__name__
            benign = detail["parse_warning"] in ("NonXMLContentType", "CharacterEncodingOverride")
            detail["status"] = "checked" if benign and parsed.entries else "partial"
        else:
            detail["status"] = "checked"
        if detail["priority_window_truncated"]:
            detail["status"] = "partial"
    except Exception as exc:
        detail["error"] = type(exc).__name__
        log.warning("Failed to retrieve %s: %s", name, type(exc).__name__)
        return []

    items = []
    # Optional full-text enrichment may contact only the explicitly configured
    # feed/publisher hosts (not arbitrary entry links or redirected hosts).
    approved_hosts = {public_urls.web_host(u, https_only=True)
                      for u in (feed["url"], SOURCE_PUBLICATION_PAGES.get(name))}
    approved_hosts.discard(None)
    for entry, published, reported_published in selected:
        title = clean_text(getattr(entry, "title", ""))
        rss_summary = clean_text(
            getattr(entry, "summary", "") or getattr(entry, "description", "")
        )
        url = getattr(entry, "link", "")
        if not (title and url):
            continue
        original_url = url
        url = reviewed_link(name, title, url)
        if url != original_url:
            detail["reviewed_link_corrections"] = detail.get("reviewed_link_corrections", 0) + 1
        lead = bool(LEAD_RE.search(title + " " + rss_summary))
        if not (lead or feed.get("primary")) and is_ad_or_noise(title, rss_summary):
            log.debug("Dropping ad/noise: %s", title[:80])
            continue
        categories = classify(title, rss_summary)
        if not categories and (lead or feed.get("primary")):
            categories = ["vulnerabilities"]
        if not categories:
            continue

        # Fetch bounded high-value leads rather than every news article. Do not
        # use missing CVE/score as evidence of low severity. Retry incomplete
        # recent leads on later runs; verified primary advisories are independent.
        old = previous.get(make_id(url), {})
        if normalize_title_key(old.get("title", "")) != normalize_title_key(title):
            old = {}  # shared category URLs are not evidence of the same story
        article_text = None
        if (FETCH_ARTICLES or (lead and not old.get("cve_ids"))) and budget[0] > 0:
            if public_urls.web_host(url, https_only=True) in approved_hosts:
                budget[0] -= 1
                article_text = enrich.fetch_article_text(url, allowed_hosts=approved_hosts)
            else:
                detail["article_fetch_blocked_unapproved_host"] = detail.get("article_fetch_blocked_unapproved_host", 0) + 1
                # Preserve RSS evidence and investigation leads even when the
                # optional fetch is blocked; do not infer missing evidence.
        full_context = title + ". " + rss_summary + (". " + article_text if article_text else "")

        badges = enrich.extract_badges(full_context)
        targets = guidance.extract_targets(full_context)
        impact = enrich.extract_impact(
            full_context,
            targets.get("product"),
            targets.get("is_appliance", False),
            targets.get("special"),
        )
        cve_ids = enrich.extract_cves(full_context)
        # Preserve already retrieved metadata when a later RSS-only update has
        # no CVE identifiers. Retain source facts but never infer exploitation.
        if not cve_ids and old.get("cve_ids") and not old.get("original_source_url"):
            cve_ids = old["cve_ids"]
        w5h = enrich.extract_w5h(
            title,
            article_text or rss_summary,
            badges,
            targets,
            impact.get("affected_versions"),
            published,
        )
        impact_type = enrich.classify_impact(full_context)
        threat_actors = enrich.extract_threat_actors(full_context)

        items.append({
            "id":            make_id(url),
            "type":          "news",
            "source_type":   feed.get("source_type", "news"),
            "title":         title,
            "_title_key":    normalize_title_key(title),
            "source":        feed["name"],
            "url":           url,
            **({"original_source_url": original_url} if url != original_url else {}),
            "published":     published,
            **({"reported_future_publication": reported_published} if reported_published and not published else {}),
            "categories":    categories,
            "w5h":           w5h,
            "impact_type":   impact_type,
            "threat_actors": threat_actors,
            "badges":        badges,
            "impact":        impact,
            "cve_ids":       cve_ids,
            "investigation_candidate": lead,
            "enrichment_status": "article" if article_text else ("rss_with_cve" if cve_ids else "rss_only"),
        })

    detail["classified_entries"] = len(items)
    if detail["status"] == "checked":
        if not parsed.entries:
            detail["status"] = "checked_empty"
        elif not items:
            detail["status"] = "checked_filtered"
        detail["last_successful_check"] = checked
    latest = detail.get("latest_published")
    if latest and (observed - datetime.fromisoformat(latest)).total_seconds() > 7 * 86400:
        detail["content_stale"] = True
    log.info("  -> %s | HTTP %s | raw=%d classified=%d", name, detail.get("http_status"), detail["raw_entries"], len(items))
    return items


def dedupe(items):
    def quality_score(item):
        b = item.get("badges", {})
        score = 0
        if item.get("enrichment_status") == "primary_advisory":
            score += 1000
        if b.get("active_exploitation"):
            score += 100
        score += (b.get("cvss_score") or 0) * 5
        score += (b.get("epss_score") or 0) * 20
        if item.get("source_type") == "gov_advisory":
            score += 10
        if item.get("source_type") == "vendor_research":
            score += 5
        return score

    sorted_items = sorted(items, key=quality_score, reverse=True)
    seen_ids, seen_titles, out = set(), set(), []
    for item in sorted_items:
        tid = normalize_title_key(item.get("title", ""))
        if item.get("enrichment_status") == "primary_advisory":
            tid = tid + "|" + item["id"]
        elif item.get("cve_ids"):
            tid = tid + "|" + ",".join(sorted(item["cve_ids"]))
        if item["id"] in seen_ids or (tid and tid in seen_titles):
            continue
        seen_ids.add(item["id"])
        if tid:
            seen_titles.add(tid)
        out.append(item)
    return out


RETENTION_DAYS = int(os.environ.get("VULNWIRE_RETENTION_DAYS", "21"))


def load_previous():
    try:
        return json.loads(OUTPUT_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def strip_internal_keys(items):
    return [{k: v for k, v in item.items() if not k.startswith("_")} for item in items]


def main():
    now = datetime.now(timezone.utc)
    previous_payload = load_previous()
    previous = {}
    for original in previous_payload.get("items", []):
        if original.get("id"):
            item = correct_previous_item(original)
            previous[item["id"]] = item
    old_health = previous_payload.get("feed_health_details", {})
    all_items = []
    feed_health = {}
    feed_health_details = {}
    # Structured vendor advisories run independently and before news enrichment.
    vendor_items, vendor_health = vendor_advisories.collect_php()
    all_items.extend(vendor_items)
    feed_health["PHP Security Advisories"] = len(vendor_items)
    feed_health_details["PHP Security Advisories"] = vendor_health
    budget = [ARTICLE_BUDGET]
    old_recovery = previous_payload.get("source_recovery", {})
    prior_states = old_recovery.get("sources", {})
    states, events = {}, list(old_recovery.get("audit", []))
    registry = {name: dict(value) for name, value in SOURCE_REGISTRY.items()}
    base_results = {}
    feeds = sorted(FEEDS, key=lambda f: not f.get("primary", False))
    for feed in feeds:
        name = feed["name"]
        prior = prior_states.get(name, {})
        window = 30 if prior.get("outage_started") else 7
        got = collect_feed(feed, feed_health_details, previous, budget, window_days=window)
        base_results[name] = (feed, got, feed_health_details[name])
    # Manual publishers remain visible even when no syndicated feed is available.
    for name, entry in registry.items():
        if entry["status"] == "manual":
            base_results[name] = ({"name": name, "url": None, "source_type": "vendor_research"},
                                  [], {"status": "manual", "raw_entries": 0, "classified_entries": 0})
    # Bounded round robin: oldest attempted first; active alternatives prioritized.
    pending = [n for n,(f,_,d) in base_results.items() if d["status"] in source_recovery.HARD or d["status"]=="manual" or d.get("content_stale") or d.get("publication_freshness_unknown")]
    pending.sort(key=lambda n: (not bool(prior_states.get(n, {}).get("active_alternative")), prior_states.get(n, {}).get("last_probe") or "", n))
    permitted = set(pending[:source_recovery.MAX_PROBES])
    for name, (feed, got, detail) in base_results.items():
        manual = name in registry and registry[name]["status"] == "manual"
        page = registry[name]["url"] if manual else SOURCE_PUBLICATION_PAGES.get(name)
        if not page and feed.get("url") and not feed.get("primary"):
            # Only use exact configured host; shared syndication services cannot
            # attest a publisher's identity. Root discovery still requires overlap.
            h = source_recovery.host(feed["url"])
            if h and not any(part in h for part in ("feedburner", "blogspot", "wordpress.com", "github.io")):
                page = "https://" + h + "/"
        def probe(candidate, publisher):
            response = source_recovery.public_fetch(candidate, {source_recovery.host(publisher)})
            diagnostics = {}
            candidate_items = collect_feed({**feed, "url": candidate}, diagnostics, previous, [0], response=response, window_days=30)
            return diagnostics[name], candidate_items
        known = {i.get("url") for i in previous.values() if i.get("source") == name}
        got, detail, state, new_events = source_recovery.reconcile(
            name, feed["url"], page, detail, got, prior_states.get(name, {}), now,
            source_recovery.discover, probe, known, primary=feed.get("primary", False),
            manual=manual, permitted=name in permitted)
        states[name] = state
        events.extend(new_events)
        if manual and state["status"] != "alternative_checked":
            continue
        if manual:
            registry[name]["status"] = "alternative_checked"
            registry[name]["reason"] = "Publisher-advertised RSS validated across distinct runs; original page remains monitored."
        feed_health[name] = len(got)
        feed_health_details[name] = detail
        all_items.extend(got)
    # PHP's structured API is deliberately independent; record failures and
    # request vendor-page fallback instead of replacing its structured data.
    _, _, states[vendor_advisories.NAME], new_events = source_recovery.reconcile(
        vendor_advisories.NAME, vendor_advisories.PHP_URL, "https://www.php.net/", vendor_health, vendor_items,
        prior_states.get(vendor_advisories.NAME, {}), now, source_recovery.discover,
        lambda *_: ({}, []), set(), primary=True, permitted=False)
    events.extend(new_events)
    recovery = source_recovery.summary(states, events)
    log.info("SOURCE_RECOVERY %s", json.dumps({"fallback_required": recovery["fallback_required"], "alternatives_active": recovery["alternatives_active"]}))
    for name, detail in feed_health_details.items():
        if not detail.get("last_successful_check"):
            detail["last_successful_check"] = old_health.get(name, {}).get("last_successful_check")
        log.info("SOURCE_HEALTH %s %s", name, json.dumps(detail, sort_keys=True))

    degraded = [name for name, detail in feed_health_details.items() if detail["status"] in ("failed", "invalid_feed", "partial") or detail.get("content_stale") or detail.get("publication_freshness_unknown")]
    if degraded:
        log.warning("Degraded source coverage (see individual diagnostics): %s", ", ".join(degraded))

    all_items = dedupe(all_items)

    for item in all_items:
        old = previous.get(item["id"]) or {}
        if normalize_title_key(old.get("title", "")) != normalize_title_key(item.get("title", "")):
            old = {}
        first_seen = old.get("first_seen")
        if first_seen and item.get("published"):
            try:
                if datetime.fromisoformat(first_seen) < datetime.fromisoformat(item["published"]):
                    first_seen = None
            except (ValueError, TypeError):
                first_seen = None
        item["first_seen"] = first_seen or now.isoformat(timespec="seconds")
        item["last_observed_at"] = now.isoformat(timespec="seconds")
        # This measures collection latency, not notification delivery or an
        # inferred time of vulnerability discovery. Unknown dates stay unknown.
        try:
            published = datetime.fromisoformat(item["published"].replace("Z", "+00:00"))
            observed = datetime.fromisoformat(item["first_seen"].replace("Z", "+00:00"))
            seconds = (observed - published).total_seconds()
            item["publication_to_collection_seconds"] = round(seconds) if seconds >= 0 else None
        except (KeyError, AttributeError, ValueError, TypeError):
            item["publication_to_collection_seconds"] = None

    current_ids = {i["id"] for i in all_items}
    cutoff = now.timestamp() - RETENTION_DAYS * 86400
    for old_id, old_item in previous.items():
        if old_id in current_ids:
            continue
        ts = old_item.get("published") or old_item.get("first_seen") or ""
        try:
            if datetime.fromisoformat(ts).timestamp() >= cutoff:
                # Old heuristic active flags were never KEV verification.
                # Do not reclassify an old report as confirmed on archive carryover.
                archived = dict(old_item)
                archived["archived_carryover"] = True
                badges = dict(archived.get("badges") or {})
                if badges.get("active_exploitation") and not badges.get("exploitation_status"):
                    badges["active_exploitation"] = False
                    badges["exploitation_status"] = "reported_unconfirmed"
                    badges["priority_label"] = "Investigation required"
                archived["badges"] = badges
                if "investigation_candidate" not in archived:
                    archived["investigation_candidate"] = bool(LEAD_RE.search(archived.get("title") or ""))
                all_items.append(archived)
        except ValueError:
            continue

    all_cves = sorted({c for i in all_items for c in (i.get("cve_ids") or [])})
    epss_map = enrich.fetch_epss(all_cves)
    log.info("EPSS scores retrieved for %d/%d CVEs", len(epss_map), len(all_cves))

    for item in all_items:
        cves = item.get("cve_ids") or []
        scores = [epss_map[c]["score"] for c in cves if c in epss_map]
        item.setdefault("badges", {})
        if scores:
            item["badges"]["epss_score"] = max(scores)
        elif "epss_score" not in item["badges"]:
            item["badges"]["epss_score"] = None

    all_items.sort(key=lambda i: i.get("published") or "", reverse=True)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at":   now.isoformat(timespec="seconds"),
        "source_run_id":  os.environ.get("GITHUB_RUN_ID", "local"),
        "categories":     list(CATEGORY_KEYWORDS.keys()),
        "feed_health":    feed_health,
        "feed_health_details": feed_health_details,
        "source_registry": registry,
        "source_recovery": recovery,
        "item_count":     len(all_items),
        "items":          strip_internal_keys(all_items),
    }

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(payload, indent=2))
    log.info(
        "Wrote %d news items to %s (%d carried from archive)",
        len(all_items),
        OUTPUT_PATH,
        len(all_items) - len(current_ids),
    )


if __name__ == "__main__":
    main()

