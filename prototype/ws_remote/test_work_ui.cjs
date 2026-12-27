/* node prototype/ws_remote/test_work_ui.cjs. DOM and API fixtures only, no browser or network. */
'use strict';
const {strict: assert} = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = fs.readFileSync(path.join(__dirname,'ui/work.html'),'utf8');
const code = html.match(/<script>([\s\S]*?)<\/script>/)[1];
assert.doesNotMatch(code,/innerHTML|insertAdjacentHTML|document\.write/);
// 侧栏与管理台一致；页面不自带样式，类名不与设备端步骤条 .step 冲突
const admin = fs.readFileSync(path.join(__dirname,'ui/admin.html'),'utf8');
const css = fs.readFileSync(path.join(__dirname,'ui/theme.css'),'utf8');
const labels = page => Array.from(page.split('</aside>')[0].matchAll(/nav-label">([^<]+)</g),m=>m[1]);
assert.deepEqual(labels(html).filter(name=>name!=='用户管理'),labels(admin));
for (const [,view] of html.matchAll(/href="admin\.html#(\w+)"/g)) assert.ok(view==='password' || admin.includes("'view-"+view+"'") || admin.includes('id="view-'+view+'"'),view);
assert.doesNotMatch(html,/<style| style="/);
assert.doesNotMatch(code,/'step'/);
for (const name of ['task-step','task-row','meter','task-devices','file-job']) assert.ok(css.includes('.'+name),name);
class Element {
  constructor() { this.value = ''; this.children = []; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  setAttribute(key, value) { this[key] = value; }
  querySelector() { return null; }
  showModal() { this.open = true; }
  close() { if (this.open) { this.open = false; this.onclose?.(); } }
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
  const file={id:'tx-test',state:'completed',verified:true,source:{device_id:'alpha',path:'x'},target:{device_id:'beta',path:'y'},bytes:1024,total:1024,updated:123};
  const content=el=>[el.textContent,...el.children.map(content)].join(' ');
  function fileText(props) {
    mock.drawFiles([{...file,...props}]);
    return content($('fileJobs'));
  }
  const fallback='direct connection failed: TimeoutError';
  assert.match(fileText({route:'relay',fallback}),/自动切换到 Hub 中转.*直连握手超时.*未保存两端/);
  assert.match(fileText({route:'relay',requested_route:'relay'}),/指定 Hub 中转，未尝试直连/);
  assert.doesNotMatch(fileText({route:'local'}),/直连诊断|STUN/);
  assert.match(fileText({route:'p2p',diagnostics:{transport:'quic',quic_path:'ice'}}),/QUIC · 复用 ICE 端口/);
  assert.match(fileText({route:'p2p',diagnostics:{transport:'webrtc',quic_failure:'network'}}),/QUIC 未成功，已改用 WebRTC/);
  const source={host4:2,local6:1,global6:0,stun:'configured',srflx:1,mapping:'translated'};
  const target={host4:1,global6:2,stun:'off',srflx:0,mapping:'unknown'};
  const data=fileText({route:'relay',fallback,diagnostics:{source,target,reason:'one_mapping',handshake_ms:8000}});
  assert.match(data,/自动切换到 Hub 中转.*直连耗时 8000 ms.*仅一端/);
  assert.match(data,/发送端.*内网 IPv6 × 1.*STUN 已配置.*IPv4 映射 × 1.*NAT 改写端口/);
  assert.match(data,/接收端.*公网 IPv6 × 2.*STUN 未启用.*IPv4 映射 × 0/);
  assert.doesNotMatch(data,/TimeoutError|未保存两端|unknown/);
  assert.match(fileText({route:'p2p',diagnostics:{source,handshake_ms:0}}),/IPv4 P2P 直连.*直连耗时 0 ms/);
  assert.match(fileText({route:'p2p-ipv6',diagnostics:{target}}),/IPv6 直连.*接收端/);
  assert.match(fileText({route:'p2p-lan'}),/局域网直连/);
  const warm=fileText({route:'p2p',wire_bytes:65536,delta_bytes:65536,batches:2,
    diagnostics:{reused:true,streams:2,first_payload_ms:18,goodput_bps:65536,retransmit_ppm:2500}});
  assert.match(warm,/本轮数据载荷 64.0 KiB.*复用目标文件 64.0 KiB.*小文件批次 2/);
  assert.match(warm,/已复用直连.*2 条数据流.*发送首块 18 ms.*平均有效速率 64.0 KiB.*数据重传率 0.25%/);
  assert.doesNotMatch(fileText({route:'direct',diagnostics:{source:{srflx:'invalid'},reason:'unexpected'}}),/invalid|unexpected|undefined/);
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
  $('btn-new').onclick();
  await Promise.all([mock.submit(e),mock.submit(e)]);
  assert.equal($('formDialog').open,true);
  assert.equal(writes.length,1);
  assert.equal(writes[0].steps.length,2);
  assert.equal(writes[0].steps[0].limits,undefined);
  assert.deepEqual(writes[0].steps.map(s=>s.digest),['0'.repeat(64),'1'.repeat(64)]);
  assert.equal(writes[0].interval,60);
  assert.match($('submit').textContent,/重试/);
  failure=false;
  await mock.submit(e);
  assert.deepEqual(writes[1],writes[0]);
  assert.equal($('formDialog').open,false);
  assert.equal($('detailDialog').open,true);
  assert.equal($('cancel').hidden,false);
  await mock.cancelRun();
  assert.deepEqual(writes[2],{action:'cancel'});
  $('detailClose').onclick();
  assert.equal($('detailDialog').open,false);
  await mock.toggleNotify();
  assert.equal(notices.length,0);
  const page = {events:[{seq:2,stamp:124,subject:'run-1',kind:'ok',detail:'build'}],cursor:2};
  mock.ingest(page);
  mock.ingest(page);
  assert.equal(notices.length,1);
  const many=Array.from({length:7},(_,i)=>({...file,id:'tx-'+i}));
  mock.drawFiles(many);
  assert.equal($('fileJobs').children.length,3);
  $('filesMoreButton').onclick();
  assert.equal($('fileJobs').children.length,7);
  $('filesMoreButton').onclick();
  assert.equal($('fileJobs').children.length,3);
  console.log('work UI passed: transfer diagnostics, inventory, digest pinning, schedule, retry, cancellation, notifications');
})().catch(err=>{console.error(err);process.exitCode=1;});
