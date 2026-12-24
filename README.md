# VulnWire

A static cybersecurity threat-intel node, hosted on GitHub Pages, powered by
scheduled GitHub Actions collectors. **No paid APIs, no live backend, no
environment data.** Everything runs free.

## What it shows

Tabbed card feed: **Data Breaches · Ransomware · Vulnerabilities · Zero-Days · Financial
Services · Cyber Insurance · History · CVE Reports**

Each news/CVE card has:
- Clickable headline + publication date (newest first) + source badge
- Badge row: **NEW** (first seen <48h) / **ACTIVE EXPLOITATION** / **CVSS** /
  **EPSS exploit probability** / **Priority** (Emergency out-of-band → Patch
  within 48h → Expedited cycle → Standard cycle)
- **ANALYSIS & TL;DR** — fact-dense summary (see "How analysis works" below)
- **IMPACT & SCOPE** — affected versions (or an honest "assume all until
  vendor clarifies") + how to determine impact for that product class
- **Advisory Details** — MSRC-style structured fields: Affected Scope,
  Impact classification (RCE, privilege escalation, credential theft, etc.),
  Assets & Data Impacted, Disclosure Date, Affected Products, Threat
  Attribution (known actor/malware names), Remediation, and Risk Assessment —
  all built from extracted facts and our own templated wording (no reproduced
  article prose)

The **CVE Reports** tab is a CVE Intelligence Tracker: every CVE mentioned
anywhere in the feed gets a card with an NVD DB link and cross-references to
each intelligence report that mentions it, searchable by CVE ID or keyword.

## Prioritization (KEV + EPSS + CVSS)

Priority is a unified 0–100 score with a visible rationale, mirroring how
real VM programs triage: confirmed exploitation (CISA KEV, +40) and known
ransomware use (+15) first, predicted exploitation (EPSS probability from
FIRST.org's free API, up to +25) second, theoretical severity (CVSS, up to
+20) last. Each CVE card shows the "why" — e.g. *"Confirmed exploited (CISA
KEV). EPSS 94% probability of exploitation within 30 days. CVSS 9.8."*

## EPSS surge detection (old CVEs waking up)

An old CVE that starts being exploited will eventually reach CISA KEV (KEV is
keyed on exploitation evidence, not CVE age — the collector sorts by
`dateAdded`, so it surfaces automatically) and the security press. But EPSS
usually moves first. `scripts/collect_epss_movers.py` downloads FIRST.org's
full daily EPSS snapshot (free, no key), diffs it against the previous run
(`data/epss_state.json`), and flags CVEs whose exploitation probability
jumped by >= 0.20 or crossed 0.50 (min score 0.35, top 10 per run,
all tunable via env vars). Movers are enriched from NVD and rendered as
purple "EPSS Surge" cards; EPSS >= 70% floors priority at "Patch within
48h" even without KEV listing. First run writes a baseline and reports zero
movers; surges appear from the second run onward.

## Persistent history

Each run merges with the previous `news.json` instead of overwriting it:
items keep their original `first_seen` timestamp (powering the NEW badge and
the "New (Last 48h)" stat), and stories that drop out of the RSS window are
carried forward for `VULNWIRE_RETENTION_DAYS` (default 21) as an archive.

## How analysis works (free, no LLM)

The collector fetches each article's full text (RSS summaries are often
truncated), then builds the analysis extractively: the lead sentence plus the
most fact-dense sentences — counts of affected users/records, CVE IDs,
versions, exploitation status — kept in original order, capped at ~3
sentences. Journalists' lead paragraphs are already summaries, so this stays
close to LLM-quality without any API key. Badges, affected versions, priority
labels, and CVE cross-references are extracted with deterministic rules
(`scripts/enrich.py`). Set `VULNWIRE_FETCH_ARTICLES=false` to skip full-text
fetching and fall back to RSS summaries only.

## Data sources

**Structured vulnerability data:** CISA KEV catalog (confirmed exploitation),
NVD CVE API (CVSS/descriptions), FIRST EPSS full daily snapshot (predicted
exploitation).

**News media (RSS):** The Hacker News, BleepingComputer, Krebs on Security,
Dark Reading, SecurityWeek, The Record, Insurance Journal, Reinsurance News.

**Vendor / first-party research (RSS, tagged RESEARCH):** Tenable, Wiz, Unit 42 (Palo Alto), Cisco Talos, Google Project Zero, Check Point
Research, SentinelOne Labs, Qualys, Microsoft MSRC, watchTowr Labs, Horizon3
Attack Research, ZDI Published Advisories.

**Government / community advisories (RSS, tagged ADVISORY):** CISA
Advisories, SANS ISC.

All via published RSS/APIs — syndication, not scraping. Every feed fails
soft: a dead URL logs a warning and contributes zero items. Each run embeds
a `feed_health` map (feed name → item count) in `news.json`, and the Actions
log warns about feeds returning zero, so dead or renamed feed URLs are easy
to spot and fix in the `FEEDS` list.

## Scope (read before extending)

- **Public sources only:** CISA KEV, NVD, public security/insurance RSS.
  Nothing references any organization's assets, hostnames, clients, or
  internal environment.
- **Cyber Insurance = industry news**, never anyone's book of business.
- **No tooling disclosure:** the site names no security tooling, internal or
  otherwise, and contains no environment-specific data.
- **Facts, not prose:** cards display headlines, links, and extracted facts
  with attribution — not reproduced article text.

## How it works

```
CISA KEV + NVD              Security + Insurance RSS
      │                              │
      ▼                              ▼
scripts/collect_intel.py    scripts/collect_news.py    (4x daily via Actions)
      │                              │
      └── scripts/guidance.py + scripts/enrich.py ──┐
      │                              │              │
      ▼                              ▼              │
 data/intel.json              data/news.json  ◄─────┘
      └──────────────┬───────────────┘
                     ▼
        index.html (GitHub Pages) — tabs, badges, CVE tracker, search
```

- `scripts/collect_intel.py` — CISA KEV + optional NVD enrichment, transparent
  priority scoring, badges/impact, product-aware hints.
- `scripts/collect_news.py` — RSS ingestion, category classification (with an
  insurance-domain guard), full-text fetch, extractive analysis, badges,
  impact, CVE extraction, hints.
- `scripts/collect_epss_movers.py` — full-snapshot EPSS diffing to catch
  pre-KEV, pre-press exploitation surges.
- `scripts/build_feed.py` — merges all outputs into `data/feed.json`, the
  single integration endpoint for IR dashboards and tooling.
- `scripts/enrich.py` — free analysis synthesis, badge/impact/CVE extraction,
  EPSS batch fetching, and the unified KEV+EPSS+CVSS priority scorer.
- `scripts/guidance.py` — extracts product, CVE, and port targets from item
  text (feeds the W5H brief and impact fields).
- `index.html` — renders everything client-side. All fetched text goes
  through `textContent`/DOM APIs (no `innerHTML`) to avoid injection.

## Update cycle (matched to source cadence)

Collection frequency is matched to how often each source actually changes:

- **News + KEV intel: every 2 hours** (`0 */2 * * *`). RSS flows
  continuously; CISA updates KEV during weekday business hours.
- **EPSS surge detection: once daily** (gated to the 12:00 UTC run inside
  the workflow). FIRST publishes EPSS scores once per day — running the
  detector more often adds no signal and shrinks per-run deltas, weakening
  surge detection.
- Manual runs (`workflow_dispatch`) execute everything including movers.

## Integration API (for IR / downstream tooling)

Every run publishes a unified, machine-readable feed at:

```
https://<user>.github.io/<repo>/data/feed.json
```

It merges news, KEV intel, and EPSS movers into one stable schema
(`schema_version` bumps on breaking changes). Each item carries: `id`,
`type` (news / cve / epss_mover), `title`, `url`, `source`, `published`,
`categories`, `badges` (exploitation status, CVSS, EPSS, priority),
`impact_type`, `threat_actors`, `w5h` (the structured advisory), `cve_ids`,
and `impact` (affected versions + verification steps). Individual endpoints
(`news.json`, `intel.json`, `movers.json`) remain available. Consume with
plain HTTP GET — no auth, cache-bust with `?t=<timestamp>` if needed.

## Setup

1. Push to GitHub, enable **Pages** (repo root).
2. Optional free key: `NVD_API_KEY` repo secret (raises the NVD rate limit;
   request at nvd.nist.gov/developers/request-an-api-key). Nothing else needed.
3. **Settings → Actions → General → Workflow permissions:** Read and write.
4. Trigger the workflow manually once so `data/*.json` exist before Pages
   serves the page.

## Configuring feeds

Edit `FEEDS` in `scripts/collect_news.py`. **Verify each URL** — RSS paths
change. Category keywords live in `CATEGORY_KEYWORDS`; the insurance guard in
`INSURANCE_REQUIRED_TERMS`.

## Local testing

Collectors need outbound access to feed hosts (designed for Actions). To
preview the UI locally, serve over HTTP (not `file://`):

```
python3 -m http.server 8000   # then open http://localhost:8000
```

The included `data/*.json` are sample data; the first real run overwrites them.

## Intelligence reliability and primary sources

The public PHP repository advisories are ingested independently via GitHub's
published repository-advisory API. The vendor CVE, component, severity and
version ranges are used when present; missing facts remain unknown. PHP release announcements, Microsoft Security Update Guide, Cisco PSIRT,
Fortinet PSIRT, AWS Security Bulletins, and Ubuntu Security Notices are monitored
through their official RSS subscriptions. Mandiant is monitored through the
Google Cloud Threat Intelligence subscription.

Critical/RCE/exploitation headlines are retained as investigation leads even
when a feed has no CVE or score. A bounded article-fetch budget (default 12,
`VULNWIRE_PRIORITY_ARTICLE_BUDGET`) supplements RSS data; setting it to zero
disables article retrieval. The investigation-lead flag is **not** a verified
emergency or an assertion of local exposure. Reported exploitation is separate
from confirmed KEV exploitation. CVSS v4 is supported alongside v3.

The existing numeric `feed_health` map remains compatible. Both news.json and
feed.json now also provide `feed_health_details`: HTTP status, raw and classified
entry counts, checked_at, last_successful_check, latest source publication,
and status (checked, checked_empty, checked_filtered, partial, invalid_feed,
failed). A low-volume source may legitimately return no articles; a failed
source must not advance its last-success timestamp. Content older than seven
days is marked as a freshness signal, not automatically as an outage.

Test locally with `python -m unittest discover -s tests -v`. The validation
workflow performs regression tests and a live, read-only collection probe on
pull requests; it does not commit generated feed data or require secrets.

### Source recovery and visibility

The source registry records the legacy feeds that were consolidated or require
direct publisher-page checks. It appears in both machine-readable JSON feeds and
in the dashboard's expandable **Source coverage** section. A manual source is
not a successfully checked RSS feed. A successor feed (e.g. Sophos X-Ops for
Secureworks or consolidated Recorded Future research) is not guaranteed to
include all previous category-specific posts. The dashboard flags missing or
late collection timestamps, stale-looking publication dates, unknown publication
freshness, partial sources and failures; it does not equate HTTP 200 with
complete threat coverage. Old publication dates can be normal for a low-volume
publisher. The unified feed includes `news_generated_at` separately from its
own generation time.

Verified endpoints now also include Red Hat and Oracle advisories, Help Net
Security, PortSwigger Research, Rapid7 and Huntress. The critical/investigation
filters and reported-versus-confirmed exploitation distinction remain unchanged.


### Self-monitoring and conservative source recovery

Each collection persists `source_recovery` in news.json and feed.json:
per-source outage start, consecutive failure count, publication freshness warning,
last discovery probe, candidate probation, validated alternative, fallback list,
and a rolling 200-event audit. Older audit records remain in Git history.
The original feed is always rechecked; no automatic code or configuration edits.
A maximum of four degraded publishers are probed per run in oldest-probed order
(active alternatives prioritized), with at most two advertised feed candidates
per page. Discovery uses public HTTPS publisher pages and explicit RSS/Atom
alternate links only; exact host, robots.txt, public DNS, no redirects or
credentials, bounded response sizes. It does not guess URLs or bypass controls.
An alternative must parse, have at least two dated/relevant same-publisher
records, and (for an existing source) overlap a previously observed article.
It must pass twice on distinct runs before activation; structured/primary
advisories are never silently replaced by general research feeds. A working
but older feed is not replaced merely due to age. Original endpoint recovery
rolls back the alternative; failed alternatives revert to fallback-required.
Manual publishers can use an explicitly advertised, twice-validated feed when
available, otherwise remain independent publisher-page checks.
On recovery the available feed is scanned over a bounded 30-day window, capped
at 500 entries; a short publisher feed cannot establish complete backfill.
The public dashboard lists outstanding gaps; Emerging Threat Watch independently
checks publisher pages and primary advisories, not inferred RSS success.
No private acknowledgment or enterprise data is written here.

### Collection reliability and output diagnostics

The collection cadence remains unchanged. Individual collector failures no longer
prevent the other collectors from running. The workflow publishes available data,
then marks the run failed if a collector step failed. The unified feed provides
`component_health` with per-component outcome, age, and actual source timestamp;
`generated_at` alone does not establish freshness. News entries observed after
this change include `last_observed_at` and `publication_to_collection_seconds`
when a dated publication and observed first-seen timestamp exist. Archive
carryover is marked separately. These are collection observations, not evidence
of downstream notification or acknowledgment. Distinct vendor advisories and
KEV records retain their identifiers even when titles resemble each other.
Offline regression tests exercise malformed catalog input, source degradation,
pre-CVE leads, correction evidence, changed vendor versions, and freshness.
Downstream notification behavior must be tested separately by its operator.


### Advisory intelligence, private review inbox and operational metrics

The unified feed adds `advisory_intelligence` (version 1.0) and
`reliability_metrics` without replacing existing fields or priority rules.
It records material observed changes to CVE identifiers, exploitation evidence,
CVSS, impact, affected/fixed versions and priority, plus newly observed KEV
evidence. Previous public output provides the baseline. Changes are retained
for 30 days (up to 500 events) and record snapshots for 90 days; no claim of
complete historical coverage is made. Missing enrichment is not a verified
correction. Failed sources and archive carryover cannot create revisions.
The CVE evidence index groups references without treating a multi-CVE article
as proof of exploitation for each CVE. KEV confirmation, unconfirmed reporting,
no-known-exploitation reports and unknown status remain distinct. This does not
validate public PoCs or weaponization; EPSS remains prediction, not proof.
NVD reference tags from existing CVE lookups are tracked as separate
exploit-reference evidence, never as working PoC, weaponization or active
exploitation. A missing tag is not evidence of absence. No extra requests
or exploit code downloads are made.
Each CVE reference now includes collector-check status and whether its claim
can be attributed to a single CVE. Separate checked evidence lists distinguish
successful source checks from retained or unverified observations; legacy
aggregate maturity includes historical evidence. A source check is not
independent corroboration or a new alert criterion.

The review inbox imports the existing **Emergency out-of-band** candidates
that have confirmed KEV evidence from a current collector observation. The
candidate ID is stable across unchanged observations, and public candidate
history supports catch-up for 30 days (up to 500 entries); material revisions can
reopen review. Score/rating/version-only updates and NVD reference tags remain
audited but do not reopen review when material scope, exploitation, impact,
fix and priority are unchanged. This preserves prior candidate IDs on upgrade.
It is separate from Emerging Threat Watch's P1 criteria, which
are not changed. Acknowledgments and pending entries are stored in the
current browser's local storage, not the public repository or feed; entries
persist after the feed rotates. This is not authentication-backed private
storage, automatic cross-device sync, background notification, a guarantee of delivery,
or proof of remediation. Shared browser profiles can see the same local state;
clearing site data removes it. Avoid storing organizational details here.
Use **Download private backup** and **Restore private backup** to manually
transfer review history between trusted devices, with no backend or uploads.
Restore merges by exact candidate ID and retains either device’s acknowledgment;
a distinct revision remains separate. The backup contains CVE review history
and dates, so transfer and store it privately. A malformed, oversized, or
conflicting backup is rejected before saving anything.
The public feed continues to contain only public-source facts.

The dashboard displays source check counts, fallback gaps, and sampled
publication-to-collection delay (p50/p95 seconds in JSON), not downstream
alert latency or a measure of total intelligence coverage. Review the
existing per-source and component health for failures and stale inputs.

Offline tests:
```
python -m unittest discover -s tests -v
node --test tests/alert-inbox.test.cjs watchdog/worker.test.mjs
```

The pull-request validation still runs the existing read-only live source
probe and now runs the private-inbox tests. No collector cadence or production
deployment configuration changes are required.


### Low-bandwidth monitoring and collaboration

The collector also publishes `data/watch_summary.json` from the same in-memory
public snapshot and commits it alongside the full feed. It contains component
and source health, up to 50 recent change references, up to 50 qualifying
investigation/KEV/EPSS lead references first seen or published within 72 hours,
and current public emergency candidates. Count and truncation fields identify
bounded views. It is a starting point, not complete coverage or a replacement
for the full feed, original dated publisher evidence, or independent checks.
No additional external requests, scan slots, or paid services are introduced.

Checked publisher labels are deduplicated by publisher within each exploitation
evidence class; two publications repeating one report are not independent
confirmation. Review the original source before escalating.

For collaborative development, use feature branches, pull requests and
the existing regression/source-probe workflow; never commit credentials,
private ACKs or enterprise inventory. Production branch enforcement is an
owner decision: blocking force-push/deletion can be evaluated independently
of required pull requests. The collector currently commits generated data
directly to `main`; do not enable a PR-only rule without verifying an approved
automation bypass or a safe alternative publication design. No protection
rule is changed by this code. Cloudflare build watch paths should remain
restricted to `watchdog/**`, not generated feed data. Verify Pages and
collector outcomes independently of Cloudflare build status.


### Security hardening

The static dashboard uses a restrictive meta Content Security Policy with
same-origin external JavaScript, no inline scripts, and no external
fetch connections. It renders feed strings as text and refuses executable,
credential-bearing, nonstandard-port, or obvious nonpublic source links.
Ordinary publisher URLs remain clickable; a blocked link does not remove the
underlying advisory. These are defense-in-depth controls, not a security
certification or DNS-level browser navigation guarantee.

Optional full-text article retrieval is restricted to explicitly configured
HTTPS feed/publisher hosts, public DNS answers, bounded bodies and timeouts,
no redirects and no environment credentials. A blocked enrichment keeps
RSS evidence and records a diagnostic where the host is not approved.
This reduces arbitrary outbound requests; DNS checks are not a complete
network sandbox.

Workflow actions are pinned to verified upstream commit SHAs; direct Python
dependencies have explicit versions in requirements.txt. The existing PR job
audits resolved dependencies with pip-audit and runs security and watchdog
regression tests. Audit failure holds production merge. Transitive hash
locking, dependency provenance, independent penetration testing, and
ongoing vulnerability response still require further work. No schedule,
priority formula, or paid service is introduced.
