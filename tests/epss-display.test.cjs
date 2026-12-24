const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const html = fs.readFileSync("index.html", "utf8");
const match = html.match(/function formatEpss\(score\) \{[\s\S]*?\n\s*\}/);
assert.ok(match, "formatEpss not found");
const formatEpss = vm.runInNewContext(`(${match[0]})`);

test("EPSS zero remains zero", () => assert.equal(formatEpss(0), "0.0%"));
test("small positive EPSS is not zero", () => assert.equal(formatEpss(0.00001), ">0%"));
test("typical EPSS precision", () => assert.equal(formatEpss(0.997), "99.7%"));
test("sub-certain EPSS is not certainty", () => assert.equal(formatEpss(0.99999), "<100%"));
test("EPSS one remains 100%", () => assert.equal(formatEpss(1), "100.0%"));
test("numeric strings format consistently", () => assert.equal(formatEpss("0.5"), "50.0%"));
