/* node prototype/ws_remote/test_work_ui.cjs. DOM and API fixtures only, no browser or network. */
'use strict';
const {strict: assert} = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname,'ui/work.html'),'utf8');
const code = html.match(/<script>([\s\S]*?)<\/script>/)[1];
assert.doesNotMatch(code,/innerHTML|insertAdjacentHTML|document\.write/);
class Element {
  constructor() { this.value = ''; this.children = []; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  setAttribute(key, value) { this[key] = value; }
  querySelector() { return null; }
}
const nodes = Object.fromEntries(Array.from(html.matchAll(/ id="([^"]+)"/g),m=>[m[1],new Element()]));
const $ = id => nodes[id];
for (const [key, value] of Object.entries({recipe:'health', delay:'10',count:'2',interval:'60', retries:'1'})) $(key).value = value;
const devices = ['alpha','beta'].map((id,i)=>({
  device_id:id,display_name:i?'Beta':'<img onerror=alert(1)>',enabled:true,status:i?'offline':'online',
  info:{recipes:{build:{repeatable:true,digest:String(i).repeat(64),version:'1'}}}
}));
const initial = {events:[{seq:1,stamp:123,subject:'alpha',kind:'online',detail:''}],cursor:1};
const writes = [];
const notices = [];
let failure = true, run;
class Notification {
  static async requestPermission() { return 'granted'; }
  constructor(text) { notices.push(text); }
}
const mock = {
  document:{getElementById:$,createElement:()=>new Element()},
  window:{Notification,isSecureContext:true,matchMedia:()=>({matches:false})}, Notification,
  confirm:()=>true, clearTimeout(){},setTimeout(){}, AbortController, crypto:require('node:crypto').webcrypto,
  async fetch(url,opts) {
    assert.equal(opts.credentials,'same-origin');
    if (opts.body) {
      assert.equal(opts.headers['X-Work-Request'],'1');
      assert.equal(opts.headers['Content-Type'],'application/json');
      const data = JSON.parse(opts.body);
      writes.push(data);
      if (failure) throw new Error('network');
      if (url === 'api/work') {
        run = {...data,id:'run-1',state:'running',created:123,updated:123,iteration:1,summary:{running:2}, history:[]};
      } else {
        assert.equal(url,'api/work/run-1');
        run = {...run,state:'cancelling'};
      }
      return {ok:true,status:200,json:async()=>run};
    }
    const data = url==='api/devices' ? {devices} : url==='api/work' ? {runs:run?[run]:[]} :
      url==='api/work/run-1' ? run : url.endsWith('after=0') ? initial : {cursor:1,events:[]};
    return {ok:true,status:200,json:async()=>data};
  }
};
(async()=>{
  vm.createContext(mock);
  await vm.runInContext(code,mock);
  assert.equal($('connection').hidden,true);
  assert.equal($('filesPanel').hidden,true);
  assert.equal(mock.drawFiles([{id:'tx-test',state:'running',source:{device_id:'alpha',path:'x'},target:{device_id:'beta',path:'y'},bytes:1024,total:2048,speed_bps:1024,route:'relay',updated:123}]),1);
  const row=$('fileJobs').children[0];
  assert.equal(row.children[2].value,50);
  assert.match(row.children[3].textContent,/Hub 中转/);
  assert.equal(row.children.at(-1).children.length,2);
  assert.equal($('devices').children.length,2);
  assert.equal($('devices').children[0].children[1].textContent,devices[0].display_name);
  $('selectAll').onclick();
  assert.equal(mock.makePayload().steps[0].digest,'health-v1');
  $('min_disk_gb').value='15';
  assert.equal(mock.makePayload().steps[1].limits.min_disk_gb,15);
  $('recipe').value='build';
  $('recipe').onchange();
  $('selectAll').onclick();
  const e = {preventDefault(){}};
  await Promise.all([mock.submit(e),mock.submit(e)]);
  assert.equal(writes.length,1);
  assert.equal(writes[0].steps.length,2);
  assert.equal(writes[0].steps[0].limits,undefined);
  assert.deepEqual(writes[0].steps.map(s=>s.digest),['0'.repeat(64),'1'.repeat(64)]);
  assert.equal(writes[0].interval,60);
  assert.match($('submit').textContent,/重试/);
  failure=false;
  await mock.submit(e);
  assert.deepEqual(writes[1],writes[0]);
  assert.equal($('cancel').hidden,false);
  await mock.cancelRun();
  assert.deepEqual(writes[2],{action:'cancel'});
  await mock.toggleNotify();
  assert.equal(notices.length,0);
  const page = {events:[{seq:2,stamp:124,subject:'run-1',kind:'ok',detail:'build'}],cursor:2};
  mock.ingest(page);
  mock.ingest(page);
  assert.equal(notices.length,1);
  console.log('work UI passed: inventory, digest pinning, schedule, retry, cancellation, notifications');
})().catch(err=>{console.error(err);process.exitCode=1;});
