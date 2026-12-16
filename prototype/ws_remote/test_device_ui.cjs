/* Run the local settings page against a simulated DOM, without changing login items. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(__dirname + '/ui/device.html', 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const tick = () => new Promise(resolve => setImmediate(resolve));

function element() {
  const names = new Set();
  return {
    style: {}, classList: {
      toggle(k,on) { if(on) names.add(k); else names.delete(k); },
      add(k) { names.add(k); }, remove(k) { names.delete(k); }, contains(k) { return names.has(k); }
    },
    addEventListener(k,fn) { this[k]=fn; }, appendChild() {}, setAttribute(k,v) { this[k]=v; }
  };
}
async function page(background) {
  const nodes = Object.fromEntries(Array.from(html.matchAll(/ id="([^"]+)"/g),m=>[m[1],element()]));
  const $ = id => nodes[id], writes = [], window = {location:{href:''}};
  const prefs = {supported:true, enabled:false, assistant_enabled:background ? true : null};
  const timers = {};
  const info = background ? {platform:'Windows',windesk:{installed:true,assistant:'waiting'}} : {platform:'Darwin'};
  vm.runInNewContext(script, {
    window, document:{getElementById:$,querySelectorAll:()=>[],createElement:element,createTextNode:element},
    navigator:{userAgent:'fixture'}, setTimeout(){}, setInterval(fn,n){timers[n]=fn;},
    async fetch(url,opts) {
      assert.equal(opts.headers['X-Local-Config'],'1');
      const name = url.split('/').pop();
      if (opts.method === 'POST') {
        writes.push(name);
        if (name === 'autostart') {
          const {target,enabled} = JSON.parse(opts.body);
          assert.ok(['device','assistant'].includes(target));
          prefs[target==='device'?'enabled':'assistant_enabled']=enabled;
        }
      }
      const data = {info, autostart:{...prefs,ok:true}, status:{state:'online'}, config:{},
                    windesk:{ok:true,open_in_browser:true}}[name];
      return {ok:true,status:200,json:async()=>data};
    }
  });
  await tick();
  assert.equal($('autostart-toggle').disabled,false);
  assert.equal($('assistant-label').classList.contains('hidden'),!background);
  assert.equal($('desktop-controls').classList.contains('hidden'),!background);
  assert.deepEqual(writes,[]);
  $('autostart-toggle').checked=true;
  $('autostart-toggle').change();
  await tick();
  assert.equal(prefs.enabled,true);
  if (!background) return;
  assert.equal($('assistant-toggle').checked,true);
  $('assistant-toggle').checked=false;
  $('assistant-toggle').change();
  await tick();
  assert.equal(prefs.assistant_enabled,false);
  assert.equal($('autostart-toggle').checked,true);
  await $('btn-windesk').click();
  assert.equal(window.location.href,'teamworkers-desktop:open');
  info.windesk.assistant='selecting';
  timers[10000]();
  await tick();
  assert.equal($('btn-windesk').disabled,true);
  assert.deepEqual(writes,['autostart','autostart','windesk']);
}
Promise.all([page(false),page(true)]).then(()=>console.log('PASS local device UI, independent toggles and assistant launch'));
