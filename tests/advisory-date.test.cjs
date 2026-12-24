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
