"use strict";

/* ════════════════════════════════════════════════════════
   TAB DEFINITIONS
   ════════════════════════════════════════════════════════ */
const TABS = [
  { id: "all",              label: "All Intel",         icon: "◈" },
  { id: "vulnerabilities",  label: "Vulnerabilities",   icon: "⚠" },
  { id: "zero_day",         label: "Zero-Days",         icon: "⚡" },
  { id: "ransomware",       label: "Ransomware",        icon: "🔒" },
  { id: "data_breaches",    label: "Data Breaches",     icon: "🔓" },
  { id: "financial_services", label: "Financial Svcs",  icon: "🏦" },
  { id: "cyber_insurance",  label: "Cyber Insurance",   icon: "🛡" },
  { id: "history",          label: "History",           icon: "⏱" },
  { id: "cve_tracker",      label: "CVE Reports",       icon: "⚙" },
];

/* ════════════════════════════════════════════════════════
   STATE
   ════════════════════════════════════════════════════════ */
let allItems   = [];
let cveIndex   = Object.create(null);
let maturityIndex = {};
let activeTab  = "all";
let activeFilter = null;
let searchQuery  = "";
let sortMode     = "date_priority"; // "date_priority" | "priority_date"
let dateWindow   = 1;              // days: 1=today, 7, 30, 0=all

/* ════════════════════════════════════════════════════════
   DEDUPLICATION
   Dedupe by: exact URL hash, then normalized title
   (same story from two outlets → keep first/best)
   ════════════════════════════════════════════════════════ */
function dedupeItems(items) {
  const seenUrls   = new Set();
  const seenTitles = new Set();
  const out = [];

  // Sort by priority score desc first, so best version wins
  const sorted = [...items].sort((a, b) => {
    const pa = a.priority?.priority_score ?? (a.badges?.active_exploitation ? 90 : 0);
    const pb = b.priority?.priority_score ?? (b.badges?.active_exploitation ? 90 : 0);
    return pb - pa;
  });

  for (const item of sorted) {
    const url = (VulnWireSecurity.externalUrl(item.url) || "").replace(/\/$/, "").toLowerCase();
    const title = normalizeTitle(item.title || "");
    const cves = [...(item.cve_ids || [])].sort().join(",");
    const primary = item.enrichment_status === "primary_advisory";
    // Separate distinct advisories even when headlines or landing URLs coincide.
    const normTitle = primary || item.type === "cve" || item.type === "epss_mover" ? item.type + ":" + (item.id || url) : title ? title + "|" + cves : "";
    const urlKey = url && url !== "#" ? url + "|" + cves + "|" + (primary || item.type === "cve" || item.type === "epss_mover" ? item.type + ":" + (item.id || url) : "news") : "";

    if (urlKey && seenUrls.has(urlKey)) continue;
    if (normTitle && seenTitles.has(normTitle)) continue;

    if (urlKey) seenUrls.add(urlKey);
    if (normTitle) seenTitles.add(normTitle);
    out.push(item);
  }
  return out;
}

function normalizeTitle(t) {
  return t.toLowerCase()
    .replace(/[^a-z0-9\s]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    // strip common noise words that differ between outlets
    .replace(/\b(the|a|an|in|on|at|to|of|and|or|for|with|how|why|what|new|says|report|analysis)\b/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 80); // compare first 80 chars
}

/* ════════════════════════════════════════════════════════
   CVE INDEX
   ════════════════════════════════════════════════════════ */
function buildCveIndex() {
  cveIndex = Object.create(null);
  allItems.forEach(item => {
    (Array.isArray(item.cve_ids) ? item.cve_ids : []).filter(VulnWireSecurity.validCve).forEach(cve => {
      if (!cveIndex[cve]) cveIndex[cve] = [];
      // Only add if not already referencing same item
      if (!cveIndex[cve].find(i => i.id === item.id)) {
        cveIndex[cve].push(item);
      }
    });
  });
}

/* ════════════════════════════════════════════════════════
   NORMALISE CVE ITEMS → card shape
   ════════════════════════════════════════════════════════ */
function cveToCard(cve) {
  return {
    id:           cve.cve_id,
    type:         "cve",
    source_type:  "gov_advisory",
    title:        cve.title || cve.cve_id,
    source:       (cve.sources && cve.sources[0]?.name) || "CISA KEV",
    url:          (cve.sources && cve.sources.find(s => s.name === "NVD")?.url) || "#",
    published:    cve.date_added_to_kev,
    date_added_to_kev: cve.date_added_to_kev || null,
    first_seen:   cve.first_seen || null,
    categories:   ["vulnerabilities"],
    analysis:     cve.description || "",
    badges:       cve.badges || {},
    impact:       cve.impact || null,
    priority:     cve.priority || null,
    priority_reason: cve.priority?.reason || null,
    cve_ids:      [cve.cve_id],
    w5h:          cve.w5h || null,
    impact_type:  cve.impact_type || null,
    threat_actors: cve.threat_actors || [],
  };
}

/* ════════════════════════════════════════════════════════
   FILTERING & SORTING
   ════════════════════════════════════════════════════════ */
function itemsForTab(tabId) {
  let items;
  if (tabId === "all" || tabId === "history") {
    items = [...allItems];
  } else {
    items = allItems.filter(i => (i.categories || []).includes(tabId));
  }
  return sortItems(items);
}

function priorityTier(item) {
  const label = (item.priority?.priority_label || item.badges?.priority_label || "").toLowerCase();
  if (label.includes("emergency"))  return 0;
  if (label.includes("48"))         return 1;
  if (label.includes("expedited"))  return 2;
  if (label.includes("standard"))   return 3;
  // Fall back to score buckets for items without a label
  const score = item.priority?.priority_score ?? 0;
  if (score >= 80) return 0;
  if (score >= 55) return 1;
  if (score >= 30) return 2;
  return 3;
}

function itemDate(item) {
  return item.published || item.first_seen || "";
}

function sortItems(items) {
  return [...items].sort((a, b) => {
    if (sortMode === "date_priority") {
      // Primary: date bucket (same day groups together), Secondary: priority tier, Tertiary: exact time
      const da = itemDate(a).slice(0, 10);
      const db = itemDate(b).slice(0, 10);
      if (db !== da) return db.localeCompare(da);          // newest day first
      const ta = priorityTier(a);
      const tb = priorityTier(b);
      if (ta !== tb) return ta - tb;                        // lower tier = higher priority
      return itemDate(b).localeCompare(itemDate(a));        // exact time within same day+tier
    } else {
      // priority_date: tier first, then date within tier
      const ta = priorityTier(a);
      const tb = priorityTier(b);
      if (ta !== tb) return ta - tb;
      return itemDate(b).localeCompare(itemDate(a));
    }
  });
}

function applyFilters(items) {
  let out = items;

  // Date window filter (skip for history tab which is always all-time)
  if (dateWindow > 0 && activeTab !== "history") {
    const cutoff = Date.now() - dateWindow * 86400 * 1000;
    out = out.filter(i => {
      const d = new Date(itemDate(i)).getTime();
      return !isNaN(d) && d >= cutoff;
    });
  }

  // Search query
  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    out = out.filter(i => {
      const blob = [
        i.title, i.analysis, i.description,
        ...(i.cve_ids || []),
        ...(i.threat_actors || []),
        i.source, i.impact_type,
        i.w5h?.technology, i.w5h?.who_impacted, i.w5h?.what_impacted,
      ].join(" ").toLowerCase();
      return blob.includes(q);
    });
  }

  // Quick filter button
  if (activeFilter) {
    switch (activeFilter) {
      case "active_exploitation": out = out.filter(i => i.badges?.active_exploitation); break;
      case "kev":                 out = out.filter(i => i.badges?.active_exploitation || i.type === "cve"); break;
      case "critical":            out = out.filter(i => (i.badges?.cvss_score || 0) >= 9.0 || i.badges?.cvss_rating?.toLowerCase() === "critical"); break;
      case "investigation":       out = out.filter(i => i.investigation_candidate); break;
      case "reported_exploitation": out = out.filter(i => i.badges?.exploitation_status === "reported_unconfirmed"); break;
      case "ransomware":          out = out.filter(i => (i.categories || []).includes("ransomware") || (i.threat_actors || []).some(a => /lockbit|blackcat|alphv|clop|akira|royal|conti|ryuk/i.test(a))); break;
      case "zero_day":            out = out.filter(i => (i.categories || []).includes("zero_day")); break;
      case "epss_surge":          out = out.filter(i => i.badges?.epss_surge || i.type === "epss_mover"); break;
    }
  }
  return out;
}

/* ════════════════════════════════════════════════════════
   HELPERS
   ════════════════════════════════════════════════════════ */
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function formatDate(iso) {
  if (!iso) return null;
  const d = new Date(iso);
  if (isNaN(d.getTime())) return null;
  const options = { year: "numeric", month: "short", day: "numeric" };
  if (typeof iso === "string" && /^\d{4}-\d{2}-\d{2}$/.test(iso)) options.timeZone = "UTC";
  return d.toLocaleDateString("en-US", options);
}

function isoDay(iso) { return (iso || "").slice(0, 10) || "unknown"; }

function isNew(item) {
  if (!item.first_seen) return false;
  const fs = new Date(item.first_seen).getTime();
  return !isNaN(fs) && (Date.now() - fs) < 48 * 3600 * 1000;
}

function cardSeverityClass(item) {
  if (item.badges?.active_exploitation)         return "sev-emergency critical";
  if (item.type === "epss_mover")               return "sev-surge";
  const cvss = item.badges?.cvss_score;
  if (cvss >= 9.0 || item.badges?.cvss_rating?.toLowerCase() === "critical") return "sev-high";
  if (cvss >= 7.0)                              return "sev-high";
  if (cvss >= 4.0)                              return "sev-medium";
  return "";
}

function priorityBadgeClass(label) {
  if (!label) return "b-priority-std";
  const l = label.toLowerCase();
  if (l.includes("emergency"))  return "b-priority-emergency";
  if (l.includes("48"))         return "b-priority-48h";
  if (l.includes("expedited") || l.includes("investigation")) return "b-priority-exp";
  return "b-priority-std";
}

function cvssClass(score) {
  if (score >= 9.0) return "b-cvss-crit";
  if (score >= 7.0) return "b-cvss-high";
  return "b-cvss-med";
}

/* ════════════════════════════════════════════════════════
   BADGE ROW BUILDER
   ════════════════════════════════════════════════════════ */
function makeBadgeRow(item) {
  const badges = item.badges || {};
  const row = el("div", "badge-row");
  const add = (cls, text) => row.appendChild(el("span", `badge ${cls}`, text));

  if (isNew(item))                     add("b-new",   "● NEW");
  if (badges.active_exploitation)      add("b-exploit b-kev", "⚠ ACTIVE EXPLOITATION");
  else if (badges.exploitation_status === "reported_unconfirmed") add("b-priority-exp", "EXPLOITATION REPORTED — UNCONFIRMED");
  if (item.investigation_candidate) add("b-priority-exp", "INVESTIGATION LEAD");
  if ((item.categories||[]).includes("zero_day")) add("b-zeroday", "ZERO-DAY");
  if ((item.categories||[]).includes("ransomware") || (item.threat_actors||[]).some(a => /lockbit|blackcat|alphv|clop|akira|royal|conti|ryuk/i.test(a)))
    add("b-ransomware", "RANSOMWARE");
  if (badges.cvss_score != null)
    add(cvssClass(badges.cvss_score), `CVSS ${badges.cvss_version || ""} ${badges.cvss_score} ${badges.cvss_rating || ""}`.trim());
  else if (badges.cvss_rating?.toLowerCase() === "critical") add("b-cvss-crit", "CRITICAL — VENDOR RATING");
  if (badges.epss_surge)               add("b-surge",  "EPSS SURGE");
  if (badges.epss_score != null)       add("b-epss",   `EPSS ${(badges.epss_score * 100).toFixed(0)}%`);
  if (badges.priority_label)           add(priorityBadgeClass(badges.priority_label), `⏱ ${badges.priority_label}`);

  return row.children.length ? row : null;
}

/* ════════════════════════════════════════════════════════
   CARD BUILDER
   ════════════════════════════════════════════════════════ */
function makeCard(item) {
  const card = el("div", `card ${cardSeverityClass(item)}`);

  // ── Header ──────────────────────────────────────────
  const head = el("div", "card-head");
  const meta = el("div", "card-meta");

  const title = el("a", "card-title", item.title);
  VulnWireSecurity.setExternalLink(title, item.url);
  meta.appendChild(title);

  const dateStr = formatDate(item.published);
  if (dateStr) {
    const d = el("div", "card-date");
    d.append(el("span", null, "🕑"), el("span", null, dateStr));
    meta.appendChild(d);
  }

  const srcCol = el("div", "source-col");
  srcCol.appendChild(el("div", "source-badge", item.source));
  if (item.source_type === "vendor_research")
    srcCol.appendChild(el("div", "src-type-tag research", "Research"));
  else if (item.source_type === "gov_advisory")
    srcCol.appendChild(el("div", "src-type-tag advisory", "Advisory"));

  head.append(meta, srcCol);
  card.appendChild(head);

  // ── Badges ──────────────────────────────────────────
  const badgeRow = makeBadgeRow(item);
  if (badgeRow) card.appendChild(badgeRow);

  // ── Priority reason ──────────────────────────────────
  if (item.priority_reason) {
    const pr = el("div", "priority-reason", "WHY: " + item.priority_reason);
    card.appendChild(pr);
  }

  // ── Executive Summary ────────────────────────────────
  card.appendChild(el("div", "sec-label", "Executive Summary"));
  const summaryText = item.analysis || item.description ||
    (item.w5h ? item.w5h.why_it_matters : null) || "See advisory details below.";
  card.appendChild(el("div", "summary-text", summaryText));

  // ── Impact & Scope ───────────────────────────────────
  if (item.impact) {
    const box = el("div", "impact-box");
    const hdr = el("div", "impact-header");
    hdr.append(el("span", "icon", "◈"), el("span", null, "Impact & Scope"));
    box.appendChild(hdr);

    const f1 = el("div", "impact-field");
    f1.append(
      el("div", "impact-field-label", "Affected Versions"),
      el("div", "impact-field-value", item.impact.affected_versions || "Not specified.")
    );
    box.appendChild(f1);

    if (item.impact.how_to_check) {
      const f2 = el("div", "impact-field");
      f2.append(
        el("div", "impact-field-label", "How to Determine Impact"),
        el("div", "impact-field-value impact-check", item.impact.how_to_check)
      );
      box.appendChild(f2);
    }
    card.appendChild(box);
  }

  // ── Advisory Details (W5H) ───────────────────────────
  if (item.w5h) card.appendChild(makeW5HBox(item.w5h, item));

  // ── Read link ────────────────────────────────────────
  const link = el("a", "card-link");
  VulnWireSecurity.setExternalLink(link, item.url);
  link.append(el("span", null, "↗"), el("span", null, "Read full article"));
  card.appendChild(link);

  return card;
}

/* ════════════════════════════════════════════════════════
   W5H / ADVISORY BOX
   ════════════════════════════════════════════════════════ */
function makeW5HBox(w5h, item) {
  const box = el("div", "w5h-box");
  box.appendChild(el("div", "w5h-title", "Advisory Details"));

  const rows = [
    ["Affected Scope",       w5h.who_impacted],
    ["Assets & Data",        w5h.what_impacted],
    [item?.date_added_to_kev && w5h.when === item.date_added_to_kev ? "CISA KEV Added" : "Source Date",      w5h.when],
    ["Affected Products",    w5h.technology],
    ["Remediation",          w5h.upgrade_action],
    ["Risk Assessment",      w5h.why_it_matters],
  ];
  if (item?.impact_type)
    rows.splice(1, 0, ["Impact Classification", item.impact_type]);
  if (item?.threat_actors?.length)
    rows.splice(rows.length - 1, 0, ["Threat Attribution", item.threat_actors.join(", ")]);

  rows.forEach(([k, v]) => {
    if (!v || v === "—") return;
    const row = el("div", "w5h-row");
    row.append(el("div", "w5h-key", k), el("div", "w5h-val", v));
    box.appendChild(row);
  });
  return box;
}

/* ════════════════════════════════════════════════════════
   CVE TRACKER CARD
   ════════════════════════════════════════════════════════ */
function makeCveCard(cveId, refs) {
  const card = el("div", "cve-card");

  const top = el("div", "cve-card-top");
  const pill = el("span", "cve-pill");
  pill.append(el("span", null, "⚠"), el("span", null, cveId));

  const nvd = el("a", "nvd-link");
  nvd.href = `https://nvd.nist.gov/vuln/detail/${cveId}`;
  nvd.target = "_blank";
  nvd.rel = "noopener noreferrer";
  nvd.append(el("span", null, "NVD DB"), el("span", null, "↗"));
  top.append(pill, nvd);
  card.appendChild(top);
  const group = maturityIndex[cveId];
  const maturity = group?.maturity;
  const refEvidence = group?.exploit_reference_evidence || [];
  if (refEvidence.includes("exploit_reference_tagged")) card.appendChild(el("div", "coverage-meta", "NVD tagged an exploit reference — working PoC, weaponization and active exploitation not established by this tag."));
  if (maturity) card.appendChild(el("div", "coverage-meta", "Public evidence: " + maturity.replaceAll("_", " ") + " — not a local exposure assessment."));
  if (Array.isArray(group?.checked_evidence)) {
    const labels = group.checked_evidence.map(value => value.replaceAll("_", " "));
    card.appendChild(el("div", "coverage-meta", "Collector-checked evidence: " + (labels.join(", ") || "none in this snapshot") + " — source check, not independent confirmation."));
    const sourceLabels = Object.entries(group.checked_evidence_sources || {}).map(([value, sources]) =>
      value.replaceAll("_", " ") + ": " + sources.join(", "));
    if (sourceLabels.length) card.appendChild(el("div", "coverage-meta", "Checked publisher references: " + sourceLabels.join(" · ") + " (may repeat the same underlying claim)."));
    if (refEvidence.includes("exploit_reference_tagged") && !group.checked_exploit_reference_evidence?.includes("exploit_reference_tagged")) {
      card.appendChild(el("div", "coverage-meta", "Exploit-reference tag not rechecked in this snapshot."));
    }
  }

  card.appendChild(el("div", "ref-label", `Referenced in ${refs.length} Intelligence Report${refs.length !== 1 ? "s" : ""}`));

  refs.forEach((item, i) => {
    const wrap = el("div", "ref-item");

    const a = el("a", "ref-title");
    VulnWireSecurity.setExternalLink(a, item.url);
    a.append(el("span", "chain", "🔗"), el("span", null, item.title));
    wrap.appendChild(a);

    if (item.analysis) wrap.appendChild(el("div", "ref-desc", item.analysis));

    const metaEl = el("div", "ref-meta");
    metaEl.appendChild(document.createTextNode(`Source: ${item.source}  ·  ${isoDay(item.published)}`));
    if (item.badges?.cvss_score != null) {
      metaEl.appendChild(document.createTextNode("  ·  "));
      const cv = el("span", "cvss-red", `CVSS: ${item.badges.cvss_score} ${(item.badges.cvss_rating||"").toUpperCase()}`);
      metaEl.appendChild(cv);
    }
    wrap.appendChild(metaEl);

    if (item.badges?.priority_label)
      wrap.appendChild(el("div", "ref-priority", `Priority: ${item.badges.priority_label}`));

    if (i < refs.length - 1)
      wrap.appendChild(el("hr", "ref-divider"));
    card.appendChild(wrap);
  });

  return card;
}

/* ════════════════════════════════════════════════════════
   STATS STRIP
   ════════════════════════════════════════════════════════ */
function renderStats() {
  const strip = document.getElementById("statsStrip");
  strip.textContent = "";
  const active    = allItems.filter(i => i.badges?.active_exploitation).length;
  const newCount  = allItems.filter(isNew).length;
  const critCount = allItems.filter(i => (i.badges?.cvss_score || 0) >= 9.0 || i.badges?.cvss_rating?.toLowerCase() === "critical").length;
  const epssCount = allItems.filter(i => i.type === "epss_mover" || i.badges?.epss_surge).length;
  const ransCount = allItems.filter(i => (i.categories||[]).includes("ransomware")).length;

  [
    { n: allItems.length,             l: "Intel Items",         cls: "" },
    { n: active,                      l: "Active Exploitation", cls: "red" },
    { n: critCount,                   l: "CVSS Critical",       cls: "amber" },
    { n: Object.keys(cveIndex).length,l: "CVEs Tracked",        cls: "cyan" },
    { n: epssCount,                   l: "EPSS Surges",         cls: "purple" },
    { n: newCount,                    l: "New (Last 48h)",      cls: "" },
  ].forEach(d => {
    const box = el("div", `stat-box ${d.cls}`);
    box.appendChild(el("div", "num", d.n));
    box.appendChild(el("div", "lbl", d.l));
    strip.appendChild(box);
  });
}

/* ════════════════════════════════════════════════════════
   TABS
   ════════════════════════════════════════════════════════ */
function renderTabs() {
  const bar = document.getElementById("tabBar");
  bar.textContent = "";
  TABS.forEach(tab => {
    let count;
    if      (tab.id === "cve_tracker") count = Object.keys(cveIndex).length;
    else if (tab.id === "history")     count = allItems.length;
    else if (tab.id === "all")         count = allItems.length;
    else count = allItems.filter(i => (i.categories||[]).includes(tab.id)).length;

    const btn = el("button", `tab${tab.id === activeTab ? " active" : ""}`);
    btn.append(el("span", null, tab.icon + " "), el("span", null, tab.label), el("span", "cnt", count));
    btn.addEventListener("click", () => { activeTab = tab.id; activeFilter = null; renderAll(); });
    bar.appendChild(btn);
  });
}

/* ════════════════════════════════════════════════════════
   FILTER BUTTONS
   ════════════════════════════════════════════════════════ */
function renderFilterBtns() {
  document.querySelectorAll("#filterBtns [data-filter]").forEach(btn => {
    const f = btn.dataset.filter;
    btn.classList.toggle("active-filter", f === activeFilter);
    btn.onclick = () => {
      activeFilter = activeFilter === f ? null : f;
      renderAll();
    };
  });
}

/* ════════════════════════════════════════════════════════
   MAIN RENDER
   ════════════════════════════════════════════════════════ */
function renderAll() {
  renderTabs();
  renderStats();
  renderFilterBtns();

  const trackerPanel = document.getElementById("trackerPanel");
  const cardGrid     = document.getElementById("cardGrid");
  const toolbar      = document.getElementById("toolbar");

  if (activeTab === "cve_tracker") {
    trackerPanel.classList.remove("hidden");
    cardGrid.classList.add("hidden");
    toolbar.classList.add("hidden");
    renderTracker(document.getElementById("cveSearch").value);
    return;
  }

  trackerPanel.classList.add("hidden");
  cardGrid.classList.remove("hidden");
  toolbar.classList.remove("hidden");

  let items = itemsForTab(activeTab);
  items = applyFilters(items);

  cardGrid.textContent = "";
  if (!items.length) {
    const empty = el("div", "empty-state");
    empty.appendChild(el("div", "empty-icon", "◎"));
    const isDateFiltered = dateWindow > 0 && activeTab !== "history";
    const msg = (activeFilter || searchQuery)
      ? "No items match the current filter."
      : isDateFiltered
        ? `No items in the last ${dateWindow === 1 ? "24 hours" : dateWindow + " days"}.`
        : "No items in this category yet.";
    const sub = (activeFilter || searchQuery)
      ? "Try clearing the filter or search."
      : isDateFiltered
        ? "Try expanding the date window — click 7 Days, 30 Days, or All Time."
        : "The collector will populate it on the next run.";
    empty.appendChild(el("div", "empty-msg", msg));
    empty.appendChild(el("div", "empty-sub", sub));
    cardGrid.appendChild(empty);
    return;
  }
  items.forEach(item => cardGrid.appendChild(makeCard(item)));
}

/* ════════════════════════════════════════════════════════
   CVE TRACKER RENDER
   ════════════════════════════════════════════════════════ */
function renderTracker(filter) {
  const grid = document.getElementById("trackerGrid");
  grid.textContent = "";
  const q = (filter || "").trim().toLowerCase();

  const entries = Object.entries(cveIndex)
    .filter(([cve, refs]) => {
      if (!q) return true;
      if (cve.toLowerCase().includes(q)) return true;
      return refs.some(r => (r.title + " " + (r.analysis || "")).toLowerCase().includes(q));
    })
    .sort((a, b) => {
      // Sort by max priority score of refs
      const maxScore = refs => Math.max(...refs.map(r => r.priority?.priority_score ?? 0));
      return maxScore(b[1]) - maxScore(a[1]) || b[1].length - a[1].length || a[0].localeCompare(b[0]);
    });

  if (!entries.length) {
    const empty = el("div", "empty-state");
    empty.appendChild(el("div", "empty-icon", "◎"));
    empty.appendChild(el("div", "empty-msg", q ? "No CVEs match that search." : "No CVEs referenced in current feed."));
    grid.appendChild(empty);
    return;
  }
  entries.forEach(([cve, refs]) => grid.appendChild(makeCveCard(cve, refs)));
}

/* ════════════════════════════════════════════════════════
   DATA LOADING
   ════════════════════════════════════════════════════════ */
async function safeFetch(path) {
  try {
    const res = await fetch(path + "?t=" + Date.now(), { cache: "no-store" });
    if (!res.ok) return null;
    const data = await res.json();
    return VulnWireSecurity.validFeed(data) ? data : null;
  } catch { return null; }
}

function renderSourceHealth(news, intel, unified) {
  const panel = document.getElementById("coveragePanel");
  const summary = document.getElementById("coverageSummary");
  const meta = document.getElementById("coverageMeta");
  const grid = document.getElementById("coverageGrid");
  const footer = document.getElementById("systemStatus");
  const sources = Object.entries(news?.feed_health_details || {});
  const retired = Object.entries(news?.source_registry || {});
  const bad = sources.filter(([, h]) => !["checked","checked_empty","checked_filtered"].includes(h.status));
  const older = sources.filter(([, h]) => h.content_stale);
  const undated = sources.filter(([, h]) => h.publication_freshness_unknown);
  const ageHours = d => d && Number.isFinite(Date.parse(d)) ? (Date.now() - Date.parse(d)) / 3600000 : Infinity;
  const feedStale = ageHours(news?.generated_at) > 4 || ageHours(intel?.generated_at) > 4;
  const manual = retired.filter(([, h]) => h.status === "manual");
  const recovery = news?.source_recovery || {};
  const recoveries = recovery.sources || {};
  const unresolved = (recovery.fallback_required || []).length;
  const alternativeCount = (recovery.alternatives_active || []).length;
  const components = unified?.component_health || {};
  // Do not claim health from a newly built feed if an input failed or is old.
  const componentGaps = Object.entries(components).filter(([, h]) => !["checked"].includes(h.status));
  const degraded = bad.length || older.length || undated.length || feedStale || manual.length || unresolved || componentGaps.length || !unified;
  const state = !sources.length ? "unknown" : degraded ? "degraded" : "checked";
  panel.dataset.state = state;
  summary.textContent = sources.length
    ? "Source coverage: " + (sources.length - bad.length) + "/" + sources.length + " checked · " + bad.length + " failed/partial · " + older.length + " older publications" + (undated.length ? " · " + undated.length + " undated" : "") + (manual.length ? " · " + manual.length + " manual checks" : "") + (unresolved ? " · " + unresolved + " fallback checks due" : "") + (alternativeCount ? " · " + alternativeCount + " alternate feeds active" : "") + (feedStale ? " · collection late" : "")
    : "Source coverage unknown — await the next collector refresh";
  const format = d => d && Number.isFinite(Date.parse(d)) ? new Date(d).toISOString().slice(0,16).replace("T"," ") + " UTC" : "unknown";
  meta.textContent = "News collected: " + format(news?.generated_at) + " · KEV/intel collected: " + format(intel?.generated_at) + " · unified feed: " + format(unified?.generated_at) + (componentGaps.length ? " · component gaps: " + componentGaps.map(([name,h]) => name + " (" + h.status + ")").join(", ") : "") + (!unified ? " · unified feed unavailable" : "") + " · older publications may be normal for low-frequency sources.";
  footer.textContent = state === "checked" ? "COLLECTION CHECKED" : state === "unknown" ? "COVERAGE UNKNOWN" : "COVERAGE DEGRADED";
  footer.style.color = state === "checked" ? "var(--green)" : "var(--amber)";
  grid.replaceChildren();
  const ordered = [...sources].sort((a,b) => Number(["checked","checked_empty","checked_filtered"].includes(a[1].status)) - Number(["checked","checked_empty","checked_filtered"].includes(b[1].status)) || a[0].localeCompare(b[0]));
  for (const [name, h] of [...ordered, ...retired]) {
    const row = el("div", "coverage-row");
    row.dataset.state = h.status || "unknown";
    row.appendChild(el("div", "", name + " — " + (h.status || "unknown").replaceAll("_", " ")));
    const description = h.reason || ("Raw " + (h.raw_entries ?? "unknown") + " · classified " + (h.classified_entries ?? "unknown") + (h.http_status ? " · HTTP " + h.http_status : "") + " · last check " + format(h.last_successful_check) + " · latest publication " + format(h.latest_published) + (h.publication_freshness_unknown ? " (freshness unknown)" : ""));
    row.appendChild(el("div", "coverage-meta", description));
    const recoveryState = recoveries[name];
    if (recoveryState && recoveryState.status !== "base_checked") {
      row.appendChild(el("div", "coverage-meta", "Recovery: " + recoveryState.status.replaceAll("_", " ") + (recoveryState.reason ? " · " + recoveryState.reason : "") + (recoveryState.candidate_passes ? " · validations " + recoveryState.candidate_passes : "") + (recoveryState.outage_started ? " · gap since " + format(recoveryState.outage_started) : "")));
    }
    grid.appendChild(row);
  }
}

function renderPrivateInbox(unified) {
  const summary = document.getElementById("inboxSummary");
  const status = document.getElementById("inboxStatus");
  const grid = document.getElementById("inboxGrid");
  grid.replaceChildren();
  const exportButton = document.getElementById("inboxExport");
  const importButton = document.getElementById("inboxImport");
  const fileInput = document.getElementById("inboxBackupFile");
  const backupStatus = document.getElementById("inboxBackupStatus");
  exportButton.disabled = importButton.disabled = true;
  try {
    const api = window.VulnWireInbox;
    let data = api.read(localStorage);
    const observed = unified?.advisory_intelligence?.emergency_history ?? unified?.advisory_intelligence?.emergency_candidates;
    // Do not import an old snapshot as if it were newly verified.
    const age = Date.now() - Date.parse(unified?.generated_at);
    if (Array.isArray(observed) && age >= -300000 && age <= 4 * 3600000) {
      const merged = api.merge(data, observed, new Date().toISOString());
      if (JSON.stringify(data) !== JSON.stringify(merged)) localStorage.setItem(api.KEY, JSON.stringify(merged));
      data = merged;
    }
    exportButton.disabled = importButton.disabled = false;
    exportButton.onclick = () => {
      try {
        const raw = api.exportBackup(api.read(localStorage));
        const url = URL.createObjectURL(new Blob([raw], {type: "application/json"}));
        const link = document.createElement("a");
        link.href = url;
        link.download = "vulnwire-private-inbox.json";
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        backupStatus.textContent = "Backup download requested. Keep this file private.";
      } catch {
        backupStatus.textContent = "Backup could not be created; local history was not changed.";
      }
    };
    importButton.onclick = () => fileInput.click();
    fileInput.onchange = async () => {
      const file = fileInput.files?.[0];
      fileInput.value = "";
      if (!file) return;
      try {
        if (file.size > api.BACKUP_LIMIT) throw new Error("Backup too large");
        const raw = await file.text();
        // Re-read after the asynchronous file read. Newer local acknowledgments
        // are retained, and only identical candidate IDs are reconciled.
        const updated = api.importBackup(api.read(localStorage), raw);
        localStorage.setItem(api.KEY, JSON.stringify(updated));
        renderPrivateInbox(unified);
        backupStatus.textContent = "Backup merged into this browser. No data was uploaded.";
      } catch {
        backupStatus.textContent = "Restore failed. Select a valid VulnWire backup; local history was not changed.";
      }
    };
    const due = api.pending(data);
    summary.textContent = "Private emergency review inbox — " + due.length + " unacknowledged";
    status.textContent = "This browser only; clearing site data removes history. Public KEV emergency candidates (up to 30 days of catch-up), not verified company exposure; acknowledgment is not remediation." + (!Array.isArray(observed) ? " New candidates unavailable." : "");
    for (const item of due) {
      const row = el("div", "coverage-row");
      const link = el("a", "nvd-link", item.cve_id);
      link.href = "https://nvd.nist.gov/vuln/detail/" + item.cve_id;
      link.target = "_blank"; link.rel = "noopener noreferrer";
      const button = el("button", "filter-btn", "Acknowledge");
      button.addEventListener("click", () => {
        try {
          // Re-read to preserve changes made by another tab.
          const updated = api.acknowledge(api.read(localStorage), item.id, new Date().toISOString());
          localStorage.setItem(api.KEY, JSON.stringify(updated));
          renderPrivateInbox(unified);
        } catch { status.textContent = "Acknowledgment was not saved; try again when local storage is available."; }
      });
      row.append(link, el("div", "coverage-meta", "First seen here: " + formatDate(item.first_seen)), button);
      grid.appendChild(row);
    }
  } catch {
    summary.textContent = "Private emergency review inbox — unavailable";
    status.textContent = "Browser storage unavailable or invalid. No acknowledgment was saved.";
  }
}
function renderAdvisoryChanges(unified) {
  const summary = document.getElementById("changesSummary");
  const meta = document.getElementById("changesMeta");
  const grid = document.getElementById("changesGrid");
  grid.replaceChildren();
  const evidence = unified?.advisory_intelligence;
  maturityIndex = evidence?.cves || {};
  if (!evidence) { summary.textContent = "Advisory changes unavailable — awaiting upgraded collector"; return; }
  const changes = evidence.changes || [];
  summary.textContent = "Advisory changes — " + changes.length + " recorded in last 30 days";
  const m = unified.reliability_metrics;
  meta.textContent = "Observed changes, not new critical alerts." + (m ? " · " + m.sources_checked + "/" + m.sources_total + " sources checked · " + m.fallback_required + " fallback checks due · publication-to-collection p95 " + (m.publication_delay_p95_seconds == null ? "unknown" : Math.round(m.publication_delay_p95_seconds/60) + " min") + " (" + m.publication_delay_sample_count + " sampled records; not alert delivery latency)" : "");
  for (const change of changes) {
    const row = el("div", "coverage-row");
    row.append(el("div", "", (change.cve_ids || []).join(", ") + " — " + (change.title || change.source || "Advisory")),
      el("div", "coverage-meta", formatDate(change.observed_at) + " · " + (change.changed_fields || []).join(", ").replaceAll("_", " ")));
    for (const field of change.changed_fields || []) {
      if (field === "new_kev_evidence") continue;
      row.append(el("div", "coverage-meta", field.replaceAll("_", " ") + ": " + JSON.stringify(change.before?.[field] ?? null) + " → " + JSON.stringify(change.after?.[field] ?? null)));
    }
    grid.appendChild(row);
  }
}

async function loadFeed() {
  const [news, intel, movers, unified] = await Promise.all([
    safeFetch("./data/news.json"),
    safeFetch("./data/intel.json"),
    safeFetch("./data/movers.json"),
    safeFetch("./data/feed.json"),
  ]);

  renderSourceHealth(news, intel, unified);
  renderPrivateInbox(unified);
  renderAdvisoryChanges(unified);

  if (!news && !intel) {
    const empty = el("div", "empty-state");
    empty.append(el("div", "empty-icon", "⚠"), el("div", "empty-msg", "Feed data not found."),
      el("div", "empty-sub", "Run the collector workflow to populate data/news.json and data/intel.json."));
    document.getElementById("cardGrid").replaceChildren(empty);
    return;
  }

  const newsItems  = news?.items   || [];
  const cveItems   = (intel?.items  || []).map(cveToCard);
  const moverItems = (movers?.items || []).map(m => ({
    ...m,
    badges: m.severity?.cvss_score != null ? {...m.badges, cvss_score: m.severity.cvss_score, cvss_rating: m.severity.rating, cvss_version: m.severity.cvss_version} : m.badges,
    priority_reason: m.priority?.reason || null,
  }));

  // Merge then deduplicate
  allItems = dedupeItems([...newsItems, ...cveItems, ...moverItems]);
  buildCveIndex();

  // Feed meta display
  const stamps = [news?.generated_at, intel?.generated_at].filter(stamp => typeof stamp === "string" && Number.isFinite(Date.parse(stamp))).sort().reverse();
  const metaEl = document.getElementById("feedMeta");
  metaEl.replaceChildren(el("span", "highlight", String(allItems.length)), " items · ",
    el("span", "highlight", String(Object.keys(cveIndex).length)), " CVEs tracked · Updated " +
    (stamps[0] ? new Date(stamps[0]).toISOString().slice(0, 16).replace("T", " ") + " UTC" : "unknown"));

  // Default to first non-empty tab
  const firstNonEmpty = TABS.find(t =>
    t.id !== "cve_tracker" && t.id !== "history" &&
    (t.id === "all" ? allItems.length > 0 : allItems.filter(i => (i.categories||[]).includes(t.id)).length > 0)
  );
  if (firstNonEmpty) activeTab = firstNonEmpty.id;

  renderAll();
}

/* ════════════════════════════════════════════════════════
   EVENT LISTENERS
   ════════════════════════════════════════════════════════ */
document.getElementById("cveSearch").addEventListener("input", e => {
  if (activeTab === "cve_tracker") renderTracker(e.target.value);
});

let searchDebounce;
document.getElementById("mainSearch").addEventListener("input", e => {
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(() => {
    searchQuery = e.target.value.trim();
    renderAll();
  }, 180);
});

// Sort buttons
document.querySelectorAll(".sort-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    sortMode = btn.dataset.sort;
    document.querySelectorAll(".sort-btn").forEach(b => b.classList.remove("active-sort"));
    btn.classList.add("active-sort");
    renderAll();
  });
});

// Date window buttons
document.querySelectorAll(".date-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    dateWindow = parseInt(btn.dataset.days, 10);
    document.querySelectorAll(".date-btn").forEach(b => b.classList.remove("active-date"));
    btn.classList.add("active-date");
    renderAll();
  });
});

document.addEventListener("DOMContentLoaded", loadFeed);
