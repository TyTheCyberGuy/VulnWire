const test = require('node:test');
const assert = require('node:assert/strict');
const inbox = require('../alert-inbox.js');
const a = {id:'a'.repeat(24),cve_id:'CVE-2099-1234',title:'Public title'};
const revised = {...a,id:'b'.repeat(24)};
test('deduplicates and does not retain public descriptions or private fields', () => {
  const data = inbox.merge({},[a,a,{...a,id:'bad'}],'2026-12-23');
  assert.deepEqual(inbox.pending(data),[{id:a.id,cve_id:a.cve_id,first_seen:'2026-12-23',acknowledged:false}]);
});
test('acknowledgment stays local and persists across identical refresh', () => {
  const data = inbox.merge({},[a],'2026-12-23');
  const ack = inbox.acknowledge(data,a.id,'2026-12-24');
  const stored = inbox.read({getItem:()=>JSON.stringify(ack)});
  assert.equal(inbox.pending(inbox.merge(stored,[a],'later')).length,0);
});
test('unacknowledged entry persists when feed rotates; new revision opens', () => {
  const data = inbox.merge({},[a],'2026-12-23');
  assert.equal(inbox.pending(inbox.merge(data,[],'later')).length,1);
  const ack = inbox.acknowledge(data,a.id,'2026-12-24');
  assert.equal(inbox.pending(inbox.merge(ack,[revised],'2026-12-25'))[0].id,revised.id);
});
test('storage failure is explicit and malformed IDs are ignored', () => {
  assert.throws(()=>inbox.read({getItem:()=>{throw new Error('denied')}}));
  assert.throws(()=>inbox.read({getItem:()=>'{'}));
  assert.deepEqual(inbox.read({getItem:()=>JSON.stringify({bad:{id:'bad',cve_id:a.cve_id}})}),{});
});
