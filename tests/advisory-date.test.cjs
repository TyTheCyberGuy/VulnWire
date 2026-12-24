const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const html = fs.readFileSync("index.html", "utf8");
const match = html.match(/function makeW5HBox\(w5h, item\) \{[\s\S]*?\n\}/);
assert.ok(match, "makeW5HBox not found");
const el = (tag, cls, text) => ({ tag, cls, text, children: [], append(...nodes) { this.children.push(...nodes); }, appendChild(node) { this.children.push(node); } });
const makeW5HBox = vm.runInNewContext(`(${match[0]})`, { el });
const dateLabel = (item, when) => makeW5HBox({ when }, item).children.find(row => row.children.some(child => child.text === when)).children[0].text;

test("advisory dates preserve source provenance", () => {
  assert.equal(dateLabel({ date_added_to_kev: "2026-12-16" }, "2026-12-16"), "CISA KEV Added");
  assert.equal(dateLabel({}, "2025-03-21"), "Source Date");
  assert.equal(dateLabel({ date_added_to_kev: "2026-12-16" }, "2025-03-21"), "Source Date");
  assert.equal(makeW5HBox({ when: "" }, {}).children.length, 1);
});
test("CVE card normalization preserves KEV date provenance", () => {
  const cardMatch = html.match(/function cveToCard\(cve\) \{[\s\S]*?\n\}/);
  assert.ok(cardMatch, "cveToCard not found");
  const cveToCard = vm.runInNewContext(`(${cardMatch[0]})`);
  const card = cveToCard({ cve_id: "CVE-2025-29927", date_added_to_kev: "2026-12-16", w5h: { when: "2026-12-16" } });
  assert.equal(dateLabel(card, card.w5h.when), "CISA KEV Added");
  const unknown = cveToCard({ cve_id: "CVE-2025-0000", w5h: { when: "2025-03-21" } });
  assert.equal(dateLabel(unknown, unknown.w5h.when), "Source Date");
});
