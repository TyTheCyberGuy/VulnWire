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
  const api = {KEY, read, merge, acknowledge, pending};
  if (typeof module !== "undefined") module.exports = api;
  else root.VulnWireInbox = api;
})(typeof window !== "undefined" ? window : {});
