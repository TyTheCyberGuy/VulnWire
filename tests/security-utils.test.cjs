const test = require('node:test');
const assert = require('node:assert/strict');
const s = require('../security-utils.js');
test('accept ordinary publisher URLs, reject executable/nonpublic URL forms', () => {
  assert.equal(s.externalUrl('https://example.com/advisory?id=123'), 'https://example.com/advisory?id=123');
  assert.equal(s.externalUrl('http://example.com/news'), 'http://example.com/news');
  for (const input of ['javascript:alert(1)', 'data:text/html,x', '//example.com', 'file:///etc/passwd',
    'https://user:pass@example.com', 'https://example.com:8080', 'https://localhost',
    'https://127.0.0.1', 'https://0x7f000001', 'https://[::1]', 'https://x.internal',
    'https://example.com\\@evil.com', 'https://example.com\n/x', null]) assert.equal(s.externalUrl(input), null);
});
test('untrusted links never become hrefs and safe links do not leak opener or referrer', () => {
  const a = {href:'bad', removeAttribute(k) {delete this[k]}, setAttribute(k,v) {this[k]=v}};
  assert.equal(s.setExternalLink(a,'javascript:alert(1)'),false);
  assert.equal(a.href,undefined);
  const b = {};
  assert.equal(s.setExternalLink(b,'https://example.com'),true);
  assert.equal(b.rel,'noopener noreferrer');
  assert.equal(b.referrerPolicy,'no-referrer');
});
test('reject prototype names and invalid payload envelope', () => {
  for (const v of ['__proto__','constructor','CVE-not-real',null]) assert.equal(s.validCve(v),false);
  assert.equal(s.validCve('CVE-2099-1234'),true);
  assert.equal(s.validFeed({items:[{}]}),true);
  for (const v of [null,[],{}, {items:[null]}, {items:'bad'}]) assert.equal(s.validFeed(v),false);
});
test('dashboard ships restrictive CSP and only local external scripts', () => {
  const fs = require('node:fs');
  const html = fs.readFileSync(require('node:path').join(__dirname, '../index.html'), 'utf8');
  assert.match(html, /script-src 'self';/);
  assert.match(html, /connect-src 'self';/);
  assert.doesNotMatch(html, /<script\s*>/i);
  const script = fs.readFileSync(require('node:path').join(__dirname, '../dashboard.js'), 'utf8');
  assert.doesNotMatch(script, /\.innerHTML\s*=/);
});
