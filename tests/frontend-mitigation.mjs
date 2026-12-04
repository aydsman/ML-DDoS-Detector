import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

function harness() {
  let now=Date.parse('2026-12-01T06:00:00Z');
  let fail=false;
  let data={schema_version:'1',run_id:'owner-run',observed_at:new Date(now).toISOString(),
    mode:'automatic',freshness:'current',provenance:'current_owner',history_truncated:false,
    capabilities:{remove:true,disable_automatic:true},
    records:[{block_id:'one',source_ip:'10.10.10.30',state:'applied',rule_state:'installed',
      observed_at:new Date(now).toISOString(),expires_at:null,error:null}]};
  const panel={innerHTML:'',querySelector:()=>null,querySelectorAll:selector=>selector==='[data-observed]'?[{textContent:''}]:[]};
  const context=vm.createContext({document:{getElementById:()=>panel,activeElement:null},
    Date:class extends Date {static now(){return now;}},AbortSignal,
    fetch:async()=>{if(fail)throw new Error('connection lost');return {ok:true,json:async()=>JSON.parse(JSON.stringify(data))};}});
  const source=fs.readFileSync(new URL('../frontend/mitigation.js',import.meta.url),'utf8').replace(/^export /gm,'');
  vm.runInContext(source,context);
  return {panel,refresh:()=>vm.runInContext('refreshMitigation()',context),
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
