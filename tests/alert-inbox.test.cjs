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
test('portable backup preserves acknowledged and pending revisions, excluding extra fields', () => {
  const data = inbox.acknowledge(inbox.merge({}, [a,revised], '2026-12-23'), a.id, '2026-12-24');
  data[a.id].company = 'private';
  const raw = inbox.exportBackup(data);
  assert.equal(raw.includes('company'), false);
  assert.equal(raw.includes('Public title'), false);
  const restored = inbox.importBackup({}, raw);
  assert.equal(restored[a.id].acknowledged, true);
  assert.equal(inbox.pending(restored)[0].id, revised.id);
});
test('restoring either device does not lose acknowledgment or earliest review dates', () => {
  const local = inbox.acknowledge(inbox.merge({}, [a], '2026-12-23'), a.id, '2026-12-24');
  const remote = inbox.merge({}, [a,revised], '2026-12-25');
  for (const [left,right] of [[local,remote],[remote,local]]) {
    const result = inbox.importBackup(left, inbox.exportBackup(right));
    assert.equal(result[a.id].acknowledged, true);
    assert.equal(result[a.id].first_seen, '2026-12-23T00:00:00.000Z');
    assert.equal(result[a.id].acknowledged_at, '2026-12-24T00:00:00.000Z');
    assert.equal(inbox.pending(result).length, 1);
  }
});
test('malformed or conflicting backup is rejected without modifying existing data', () => {
  const data = inbox.merge({},[a],'2026-12-23');
  const before = JSON.stringify(data);
  for (const raw of ['{', '{}', JSON.stringify({format:'vulnwire-private-inbox',version:2,entries:[]}),
    JSON.stringify({format:'vulnwire-private-inbox',version:1,entries:[data[a.id], {...data[a.id],cve_id:'CVE-2099-1235'}]}),
    JSON.stringify({format:'vulnwire-private-inbox',version:1,entries:[{...data[a.id], first_seen:'invalid'}]}),
    JSON.stringify({format:'vulnwire-private-inbox',version:1,entries:[{...data[a.id], acknowledged:'true'}]}),
    ' '.repeat(inbox.BACKUP_LIMIT + 1)]) {
    assert.throws(()=>inbox.importBackup(data,raw));
    assert.equal(JSON.stringify(data),before);
  }
});
test('repeated restore is idempotent and strips injected fields', () => {
  const source = inbox.merge({},[a],'2026-12-23');
  source[a.id].extra = '<script>';
  const raw = JSON.stringify({format:'vulnwire-private-inbox',version:1,entries:Object.values(source)});
  const once = inbox.importBackup({},raw);
  assert.deepEqual(inbox.importBackup(once,raw),once);
  assert.equal(Object.hasOwn(once[a.id],'extra'),false);
});
