(function (root) {
  "use strict";
  const KEY = "vulnwire.private-inbox.v1";
  const valid = a => a && /^[a-f0-9]{24}$/.test(a.id) && /^CVE-\d{4}-\d{4,}$/.test(a.cve_id);
  function read(storage) {
    const raw = storage.getItem(KEY);
    if (!raw) return {};
    const data = JSON.parse(raw);
    if (!data || Array.isArray(data) || typeof data !== "object") throw new Error("Invalid local inbox");
    return Object.fromEntries(Object.entries(data).filter(([id, a]) => valid(a) && id === a.id));
  }
  function merge(existing, alerts, now) {
    const out = {...existing};
    for (const a of alerts || []) {
      if (!valid(a) || Object.hasOwn(out, a.id)) continue;
      out[a.id] = {id: a.id, cve_id: a.cve_id, first_seen: now, acknowledged: false};
    }
    return out;
  }
  function acknowledge(existing, id, now) {
    if (!Object.hasOwn(existing, id)) return {...existing};
    return {...existing, [id]: {...existing[id], acknowledged: true, acknowledged_at: now}};
  }
  function pending(data) {
    return Object.values(data).filter(a => !a.acknowledged).sort((a,b) => b.first_seen.localeCompare(a.first_seen));
  }
  // Portable backups are deliberately local; never transmit them to the feed.
  const BACKUP_LIMIT = 2 * 1024 * 1024;
  function cleanEntry(a) {
    const date = value => typeof value === "string" && Number.isFinite(Date.parse(value));
    if (!valid(a) || !date(a.first_seen) || typeof a.acknowledged !== "boolean" ||
        (a.acknowledged && !date(a.acknowledged_at))) throw new Error("Invalid backup entry");
    const entry = {id: a.id, cve_id: a.cve_id, first_seen: new Date(a.first_seen).toISOString(), acknowledged: a.acknowledged};
    if (entry.acknowledged) entry.acknowledged_at = new Date(a.acknowledged_at).toISOString();
    return entry;
  }
  function combine(existing, incoming) {
    const out = {...existing};
    for (const raw of incoming) {
      const entry = cleanEntry(raw);
      const prior = Object.hasOwn(out, entry.id) ? cleanEntry(out[entry.id]) : null;
      if (prior) {
        if (prior.cve_id !== entry.cve_id) throw new Error("Conflicting candidate identity");
        entry.first_seen = [prior.first_seen, entry.first_seen].sort()[0];
        const acknowledgments = [prior.acknowledged_at, entry.acknowledged_at].filter(Boolean).sort();
        entry.acknowledged = acknowledgments.length > 0;
        if (entry.acknowledged) entry.acknowledged_at = acknowledgments[0];
      }
      out[entry.id] = entry;
    }
    return out;
  }
  function exportBackup(existing) {
    const entries = Object.values(existing).map(cleanEntry);
    const raw = JSON.stringify({format: "vulnwire-private-inbox", version: 1, entries});
    if (new TextEncoder().encode(raw).length > BACKUP_LIMIT) throw new Error("Backup exceeds size limit");
    return raw;
  }
  function importBackup(existing, raw) {
    if (typeof raw !== "string" || new TextEncoder().encode(raw).length > BACKUP_LIMIT) throw new Error("Backup exceeds size limit");
    const backup = JSON.parse(raw);
    if (!backup || backup.format !== "vulnwire-private-inbox" || backup.version !== 1 || !Array.isArray(backup.entries)) throw new Error("Unsupported backup format");
    // All-or-nothing validation; no writes until the complete merge succeeds.
    return combine(existing, backup.entries);
  }
  const api = {KEY, read, merge, acknowledge, pending, BACKUP_LIMIT, exportBackup, importBackup};
  if (typeof module !== "undefined") module.exports = api;
  else root.VulnWireInbox = api;
})(typeof window !== "undefined" ? window : {});
