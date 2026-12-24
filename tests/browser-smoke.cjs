"use strict";
// Browser regression using the runner's preinstalled Chrome/Chromium and
// Node 22 DevTools WebSocket. No npm install, remote fixture, or customer data.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const {spawn} = require("node:child_process");
const root = path.resolve(__dirname, "..");
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, label, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const result = await fn();
    if (result) return result;
    await sleep(100);
  }
  throw Error("Timed out: " + label);
}
const chrome = [process.env.CHROME_PATH, "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/opt/google/chrome/chrome"].find(p => p && fs.existsSync(p));
assert.ok(chrome, "Chrome/Chromium is required for browser validation");
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "vulnwire-smoke-"));
const stamp = new Date().toISOString();
const cve = "CVE-2099-0001";
const id = "a".repeat(24);
const second = "b".repeat(24);
const literal = '<img src=x onerror="window.smokeInjected=true">';
const item = (id, title, url) => ({id, type:"news", title, url, source:"Synthetic publisher", published:stamp, first_seen:stamp, categories:["vulnerabilities"], cve_ids:[cve], analysis:"Synthetic fixture only", badges:{}, threat_actors:[]});
const news = {items:[item("one","Unsafe " + literal,"javascript:void(0)"),item("two","Safe fixture","https://vendor.com/advisory")], generated_at:stamp, feed_health_details:{"Synthetic publisher":{status:"checked",raw_entries:2,classified_entries:2}}, source_recovery:{fallback_required:["Synthetic publisher"]}};
const intel = {items:[], generated_at:stamp};
const unified = {items:[], generated_at:stamp, component_health:{news:{status:"checked"},intel:{status:"checked"},movers:{status:"checked"}},advisory_intelligence:{emergency_candidates:[{id,cve_id:cve}],changes:[],cves:{}}};
const fixtures = {"/data/news.json":news,"/data/intel.json":intel,"/data/movers.json":intel,"/data/feed.json":unified};
const staticPaths = new Set(["/index.html","/alert-inbox.js","/security-utils.js","/dashboard.js"]);
let malformed = false;
const server = http.createServer((req,res) => {
  const p = new URL(req.url,"http://localhost").pathname;
  if (Object.hasOwn(fixtures,p)) {
    res.writeHead(200,{"Content-Type":"application/json","Cache-Control":"no-store"});
    res.end(JSON.stringify(malformed && ["/data/news.json","/data/intel.json"].includes(p) ? {items:[null]} : fixtures[p]));
  } else if (staticPaths.has(p)) {
    res.writeHead(200,{"Content-Type":p.endsWith(".js")?"text/javascript; charset=utf-8":"text/html; charset=utf-8","Cache-Control":"no-store"});
    res.end(fs.readFileSync(path.join(root,p.slice(1))));
  } else {res.writeHead(404);res.end();}
});
let browser, ws;
const pending = new Map(), exceptions = [], external = [];
let seq = 0;
async function main() {
  await new Promise((resolve,reject) => {server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const origin = "http://127.0.0.1:" + server.address().port;
  browser = spawn(chrome,["--headless=new","--no-sandbox","--disable-dev-shm-usage","--disable-background-networking","--disable-extensions","--disable-sync","--no-first-run","--remote-debugging-address=127.0.0.1","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"],{stdio:"ignore"});
  let launchError; browser.once("error",e=>launchError=e);
  const port = await until(() => {if(launchError)throw launchError; if(browser.exitCode!==null)throw Error("Browser exited");try{return fs.readFileSync(path.join(profile,"DevToolsActivePort"),"utf8").split("\n")[0];}catch{return null;}},"DevTools port");
  const pages = await (await fetch("http://127.0.0.1:"+port+"/json/list")).json();
  ws = new WebSocket(pages.find(p=>p.type==="page").webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{ws.addEventListener("open",resolve,{once:true});ws.addEventListener("error",reject,{once:true});});
  ws.addEventListener("message",ev=>{
    const msg=JSON.parse(ev.data);
    if(msg.id && pending.has(msg.id)){const {resolve,reject,timer}=pending.get(msg.id);pending.delete(msg.id);clearTimeout(timer);msg.error?reject(Error(JSON.stringify(msg.error))):resolve(msg.result);}
    if(msg.method==="Runtime.exceptionThrown")exceptions.push(msg.params.exceptionDetails.text);
    if(msg.method==="Network.requestWillBeSent"){const u=msg.params.request.url;if(/^https?:/.test(u)&&!u.startsWith(origin+"/"))external.push(u);}
  });
  const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;const timer=setTimeout(()=>{pending.delete(id);reject(Error("CDP timeout: "+method));},10000);pending.set(id,{resolve,reject,timer});ws.send(JSON.stringify({id,method,params}));});
  const evaluate=async expression=>{const r=await send("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;};
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Network.enable");
  await send("Network.setBlockedURLs",{urls:["https://*"]});
  await send("Page.navigate",{url:origin+"/index.html"});
  await until(()=>evaluate('document.querySelectorAll("#cardGrid .card").length === 2'),"two real rendered cards");
  assert.equal(await evaluate('document.querySelector("#coveragePanel").dataset.state'),"degraded");
  assert.equal(await evaluate('document.querySelector("#inboxSummary").textContent.includes("1 unacknowledged")'),true);
  const links=await evaluate('Array.from(document.querySelectorAll("#cardGrid .card-title")).map(a=>({text:a.textContent,href:a.getAttribute("href"),rel:a.rel,disabled:a.getAttribute("aria-disabled")}))');
  const unsafe=links.find(a=>a.text.startsWith("Unsafe"));
  assert.equal(unsafe.text,"Unsafe "+literal);assert.equal(unsafe.href,null);assert.equal(unsafe.disabled,"true");
  const safe=links.find(a=>a.text==="Safe fixture");
  assert.equal(safe.href,"https://vendor.com/advisory");assert.match(safe.rel,/noopener/);assert.match(safe.rel,/noreferrer/);
  assert.equal(await evaluate('!document.querySelector("#cardGrid img") && !window.smokeInjected'),true);
  // Search re-renders the toolbar; it must not replace backup handlers.
  await evaluate('document.querySelector("#mainSearch").value="Safe fixture";document.querySelector("#mainSearch").dispatchEvent(new Event("input"))');
  await until(()=>evaluate('document.querySelectorAll("#cardGrid .card").length===1'),"search");
  await evaluate('document.querySelector("#mainSearch").value="";document.querySelector("#mainSearch").dispatchEvent(new Event("input"))');
  await until(()=>evaluate('document.querySelectorAll("#cardGrid .card").length===2'),"clear search");
  // Capture the real export blob, without downloading or leaving the fixture.
  await evaluate('window.exportedBlob=null;URL.createObjectURL=b=>{window.exportedBlob=b;return "blob:"+location.origin+"/synthetic"};HTMLAnchorElement.prototype.click=function(){};document.querySelector("#inboxExport").click()');
  const backup=await evaluate('window.exportedBlob ? window.exportedBlob.text() : null');
  assert.ok(backup,"export handler must create a backup");
  const parsed=JSON.parse(backup);assert.equal(parsed.entries[0].id,id);
  assert.match(await evaluate('document.querySelector("#inboxBackupStatus").textContent'),/Backup download requested/);
  // Check restore button wiring and actual file-input handler.
  assert.equal(await evaluate('window.restoreClicked=false;document.querySelector("#inboxBackupFile").click=()=>window.restoreClicked=true;document.querySelector("#inboxImport").click();window.restoreClicked'),true);
  const restored=JSON.stringify({format:"vulnwire-private-inbox",version:1,entries:[{id:second,cve_id:"CVE-2099-0002",first_seen:stamp,acknowledged:false}]});
  await evaluate('(()=>{const dt=new DataTransfer();dt.items.add(new File(['+JSON.stringify(restored)+'],"synthetic.json",{type:"application/json"}));const input=document.querySelector("#inboxBackupFile");input.files=dt.files;input.dispatchEvent(new Event("change"));})()');
  await until(()=>evaluate('document.querySelector("#inboxSummary").textContent.includes("2 unacknowledged")'),"restore");
  await evaluate('Array.from(document.querySelectorAll("#inboxGrid .coverage-row")).find(r=>r.textContent.includes("CVE-2099-0001")).querySelector("button").click()');
  await until(()=>evaluate('document.querySelector("#inboxSummary").textContent.includes("1 unacknowledged")'),"acknowledge");
  await send("Page.reload",{ignoreCache:true});
  await until(()=>evaluate('document.querySelectorAll("#cardGrid .card").length===2 && document.querySelector("#inboxSummary").textContent.includes("1 unacknowledged")'),"reload persistence");
  assert.equal(await evaluate('JSON.parse(localStorage.getItem(VulnWireInbox.KEY))["'+id+'"].acknowledged'),true);
  await evaluate('Array.from(document.querySelectorAll("#tabBar button")).find(b=>b.textContent.includes("CVE Reports")).click()');
  await until(()=>evaluate('document.querySelectorAll("#trackerGrid .cve-card").length===1'),"CVE tracker");
  malformed=true;
  await send("Page.reload",{ignoreCache:true});
  await until(()=>evaluate('document.querySelector("#cardGrid").textContent.includes("Feed data not found.")'),"malformed feed fallback");
  assert.equal(await evaluate('document.querySelector("#systemStatus").textContent'),"COVERAGE UNKNOWN");
  assert.deepEqual(exceptions,[],"unexpected browser exceptions");assert.deepEqual(external,[],"unexpected external requests");
  console.log("Browser smoke passed: CSP-compatible rendering, inert unsafe text/links, search, private backup/restore, ACK persistence, CVE tracker, malformed feed fallback.");
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(async()=>{
  if(ws)ws.close();if(browser){browser.kill();await Promise.race([new Promise(r=>browser.once("exit",r)),sleep(2000)]);}
  server.closeAllConnections();server.close();try{fs.rmSync(profile,{recursive:true,force:true});}catch{}
});
