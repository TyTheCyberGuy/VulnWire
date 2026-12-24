import test from 'node:test';
import assert from 'node:assert/strict';
import {decide, check} from './worker.mjs';
const now = Date.parse('2026-12-23T18:00:00Z');
const run = (minutes, status='completed', conclusion='success') =>
  ({status, conclusion, updated_at:new Date(now-minutes*60000).toISOString()});
const stale = run(250);
const response = (data, status=200) => ({ok:status>=200&&status<300,status,json:async()=>data});
const mock = (latest, successes, dispatchStatus=204) => {
  const calls=[];
  const fetchFn=async(url,opts)=>{
    calls.push({url,opts});
    if(opts.method==='POST') return response(null,dispatchStatus);
    return response({workflow_runs:url.includes('status=success')?successes:latest});
  };
  return {calls,fetchFn};
};
test('healthy collection does not dispatch',()=>assert.equal(decide([run(119)],[run(119)],now).reason,'recent-success'));
test('stale gap requests one recovery',()=>assert.equal(decide([stale],[stale],now).action,'recover'));
test('exact four-hour boundary',()=>assert.equal(decide([run(240)],[run(240)],now).action,'recover'));
test('queued or active runs block duplicate recovery',()=>{
  for(const s of ['queued','in_progress','waiting','requested','pending',undefined])
    assert.equal(decide([{...run(1),status:s},stale],[stale],now).action,'hold');
});
test('failed recent attempt triggers cooldown',()=>assert.equal(decide([run(15,'completed','failure'),stale],[stale],now).reason,'attempt-cooldown'));
test('older failed run can be recovered',()=>assert.equal(decide([run(61,'completed','failure'),stale],[stale],now).action,'recover'));
test('missing or invalid run history fails closed',()=>{
  for(const x of [[],null,[{...stale,updated_at:'invalid'}],[run(-60)]])
    assert.equal(decide(x,[stale],now).action,'hold');
  assert.equal(decide([stale],[],now).action,'hold');
  assert.equal(decide([stale],[run(250,'completed','failure')],now).action,'hold');
});
test('dry run makes no dispatch request',async()=>{
  const {calls,fetchFn}=mock([stale],[stale]);
  assert.equal((await check({},fetchFn,now)).action,'dry-run');
  assert.equal(calls.length,2);
});
test('enabled mode without secret fails closed',async()=>{
  const {calls,fetchFn}=mock([stale],[stale]);
  assert.equal((await check({VULNWIRE_WATCHDOG_ENABLED:'true'},fetchFn,now)).reason,'missing-secret');
  assert.equal(calls.length,0);
});
test('enabled stale recovery dispatches existing workflow only once',async()=>{
  const {calls,fetchFn}=mock([stale],[stale]);
  const result=await check({VULNWIRE_WATCHDOG_ENABLED:'true',VULNWIRE_ACTIONS_TOKEN:'fixture'},fetchFn,now);
  assert.equal(result.action,'dispatch-accepted');
  assert.equal(calls.length,3);
  assert.equal(calls[2].opts.method,'POST');
  assert.equal(calls[2].url,'https://api.github.com/repos/TyTheCyberGuy/VulnWire/actions/workflows/collect.yml/dispatches');
  assert.deepEqual(JSON.parse(calls[2].opts.body),{ref:'main',inputs:{recovery:true}});
  assert.ok(!JSON.stringify(result).includes('fixture'));
});
test('API errors and ambiguous dispatch do not retry',async()=>{
  const env={VULNWIRE_WATCHDOG_ENABLED:'true',VULNWIRE_ACTIONS_TOKEN:'fixture'};
  assert.equal((await check(env,async()=>response(null,403),now)).reason,'history-unavailable');
  const {fetchFn,calls}=mock([stale],[stale],503);
  assert.equal((await check(env,fetchFn,now)).action,'dispatch-rejected');
  assert.equal(calls.length,3);
  let n=0;
  assert.equal((await check(env,async(u,o)=>{n++;if(o.method==='POST') throw new Error('network');return response({workflow_runs:[stale]});},now)).action,'dispatch-unknown');
  assert.equal(n,3);
});

test('newer success in latest history prevents duplicate dispatch',()=>assert.equal(decide([run(90),stale],[stale],now).reason,'recent-success'));
test('unknown completed conclusion fails closed',()=>assert.equal(decide([{...run(90),conclusion:null},stale],[stale],now).action,'hold'));
