(function (root) {
  "use strict";
  // Feed links are untrusted data, not instructions or executable URLs.
  function externalUrl(value) {
    if (typeof value !== "string" || !/^https?:\/\//i.test(value) ||
        /[\u0000-\u0020\u007f\\]/.test(value)) return null;
    try {
      const url = new URL(value);
      const host = url.hostname.toLowerCase().replace(/\.$/, "");
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password ||
          url.port || !host.includes(".") || host.endsWith(".localhost") ||
          /\.(local|internal|test|invalid|example)$/.test(host) ||
          /^\d+(\.\d+){3}$/.test(host) || host.includes(":")) return null;
      return url.href;
    } catch { return null; }
  }
  function setExternalLink(anchor, value) {
    const url = externalUrl(value);
    if (!url) {
      anchor.removeAttribute("href");
      anchor.setAttribute("aria-disabled", "true");
      anchor.title = "Source URL unavailable or unsafe";
      return false;
    }
    anchor.href = url;
    anchor.target = "_blank";
    anchor.rel = "noopener noreferrer";
    anchor.referrerPolicy = "no-referrer";
    return true;
  }
  const validCve = value => typeof value === "string" && /^CVE-\d{4}-\d{4,}$/i.test(value);
  const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
  function validFeed(value) {
    return record(value) && Array.isArray(value.items) && value.items.every(record);
  }
  const api = {externalUrl, setExternalLink, validCve, validFeed};
  if (typeof module !== "undefined") module.exports = api;
  else root.VulnWireSecurity = api;
})(typeof window !== "undefined" ? window : {});
