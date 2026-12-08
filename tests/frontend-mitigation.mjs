import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

function harness() {
  let now=Date.parse('2026-12-01T06:00:00Z');
  let fail=false;
  let hold=null;
  let data={schema_version:'1',run_id:'owner-run',observed_at:new Date(now).toISOString(),
    mode:'automatic',freshness:'current',provenance:'current_owner',history_truncated:false,
    capabilities:{remove:true,disable_automatic:true},
    records:[{block_id:'one',source_ip:'10.10.10.30',state:'applied',rule_state:'installed',
      observed_at:new Date(now).toISOString(),expires_at:null,error:null}]};
  const input={disabled:false,value:'local-token',focus(){}};
  const panel={innerHTML:'',querySelector:selector=>selector==='#operator-token' && panel.innerHTML.includes('id="operator-token"')?input:null,
    querySelectorAll:selector=>selector==='[data-observed]'?[{textContent:''}]:[]};
  input.replaceWith=()=>{};
  const context=vm.createContext({document:{getElementById:()=>panel,activeElement:null},
    Date:class extends Date {static now(){return now;}},AbortSignal,
    fetch:async()=>{if(hold)await hold;if(fail)throw new Error('connection lost');return {ok:true,json:async()=>JSON.parse(JSON.stringify(data))};}});
  const source=fs.readFileSync(new URL('../frontend/mitigation.js',import.meta.url),'utf8').replace(/^export /gm,'');
  vm.runInContext(source,context);
  return {panel,input,refresh:()=>vm.runInContext('refreshMitigation()',context),
    invalidate:()=>vm.runInContext('invalidateMitigation()',context),
    pause:()=>{let release;hold=new Promise(resolve=>{release=resolve;});return ()=>{hold=null;release();};},
    advance:seconds=>{now+=seconds*1000;data.observed_at=new Date(now).toISOString();},
    fail:()=>{fail=true;},mutate:fn=>fn(data)};
}

test('observation age changes the visible verification label even when payload fields do not',async()=>{
  const h=harness();await h.refresh();
  assert.match(h.panel.innerHTML,/recent observation/);
  h.advance(6);await h.refresh();
  assert.match(h.panel.innerHTML,/historical\/unverified now/);
  h.mutate(d=>{d.records[0].observed_at='2026-12-01T06:00:06.000Z';});
  await h.refresh();assert.match(h.panel.innerHTML,/recent observation/);
});

test('malformed capability booleans never enable operator controls',async()=>{
  const h=harness();h.mutate(d=>{d.capabilities.remove='false';});
  await h.refresh();assert.match(h.panel.innerHTML,/Enforcement unavailable/);
  assert.doesNotMatch(h.panel.innerHTML,/data-control="remove"/);
});

test('unknown lifecycle states are rejected instead of displayed as valid observations',async()=>{
  const h=harness();h.mutate(d=>{d.records[0].rule_state='probably installed';});
  await h.refresh();assert.match(h.panel.innerHTML,/Enforcement unavailable/);
});

test('a connection failure retains lifecycle evidence while disabling controls',async()=>{
  const h=harness();await h.refresh();h.fail();await h.refresh();
  assert.match(h.panel.innerHTML,/Enforcement unavailable/);
  assert.match(h.panel.innerHTML,/10\.10\.10\.30/);
  assert.match(h.panel.innerHTML,/historical\/unverified now/);
  assert.match(h.panel.innerHTML,/data-control="remove" data-id="one" disabled/);
});

test('dashboard failure immediately disables existing controls and ignores a late response',async()=>{
  const h=harness();await h.refresh();
  assert.equal(h.input.disabled,false);
  const release=h.pause();const older=h.refresh();
  h.invalidate();
  assert.match(h.panel.innerHTML,/unavailable · unknown/);
  assert.match(h.panel.innerHTML,/data-control="disable" disabled/);
  assert.match(h.panel.innerHTML,/data-control="remove" data-id="one" disabled/);
  assert.equal(h.input.disabled,true);
  release();await older;
  assert.equal(h.input.disabled,true);
  assert.doesNotMatch(h.panel.innerHTML,/current · automatic/);
  await h.refresh();
  assert.match(h.panel.innerHTML,/current · automatic/);
  assert.equal(h.input.disabled,false);
});
