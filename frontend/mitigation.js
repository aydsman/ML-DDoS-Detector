// This view never turns monitor-only history into a claim of active protection.
const esc=v=>String(v??'Unknown').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let latest=null, busy=false, version=0, outcome='', signature='';
const node=()=>document.getElementById('mitigation-panel');
export function clearMitigation(message='Enforcement controls unavailable for mock data') {
  version++;latest=null;
  outcome='';
  signature='';
  node().innerHTML=`<h3>Enforcement lifecycle</h3><p>${esc(message)}</p>`;
}
function render(data) {
  latest=data;
  const nextSignature=JSON.stringify({data,outcome},(key,value)=>key==='observed_at'?undefined:value);
  if(nextSignature===signature){
    node().querySelectorAll('[data-observed]').forEach((cell,i)=>cell.textContent=data.records[i].observed_at);
    return;
  }
  signature=nextSignature;
  const oldInput=node().querySelector('#operator-token');
  const focused=oldInput && document.activeElement===oldInput;
  latest=data;
  const current=data.freshness==='current' && ['current_owner','simulated_owner'].includes(data.provenance);
  const simulated=data.provenance==='simulated_owner';
  node().innerHTML=`<h3>Enforcement lifecycle${simulated?' · SIMULATION':''}</h3><p>${simulated?'SIMULATED FIREWALL — no real protection or firewall operations. ':''}${esc(data.freshness)} · ${esc(data.mode)} · run ${esc(data.run_id)}. These observations are separate from the snapshot block history above.</p>
    <p>Expiry is a planned deadline. Only verified absence confirms removal. Stale observations do not prove current protection.</p>
    <label>Operator token <input id="operator-token" type="password" autocomplete="off" placeholder="Required for controls"></label>
    <button data-control="disable" ${!current||!data.capabilities.disable_automatic?'disabled':''}>Disable automatic mitigation</button>
    <p id="control-result" role="status">${esc(outcome||'No control request made.')}</p>
    ${data.records.length?`<div class="table-wrap"><table><thead><tr><th>Action</th><th>Lifecycle</th><th>Observed rule</th><th>Verified at</th><th>Error</th><th>Control</th></tr></thead><tbody>${data.records.map(r=>{
      const age=Date.now()-Date.parse(r.observed_at);
      const verified=current && age>=0 && age<=5000;
      return `<tr><td>${esc(r.block_id)}<small>${esc(r.source_ip)}</small></td><td>${esc(r.state)}</td><td>${esc(r.rule_state)}${simulated?' · simulated':verified?' · recent observation':' · historical/unverified now'}</td><td data-observed>${esc(r.observed_at)}</td><td>${esc(r.error??'None')}</td><td><button data-control="remove" data-id="${esc(r.block_id)}" ${!current||!data.capabilities.remove||r.rule_state==='absent'?'disabled':''}>Unblock</button></td></tr>`;
    }).join('')}</tbody></table></div>`:'<p>No lifecycle observations supplied. This does not prove protection.</p>'}
    ${data.history_truncated?'<p>History truncated to the latest 300 action records.</p>':''}`;
  node().querySelectorAll('[data-control]').forEach(b=>b.addEventListener('click',()=>control(b.dataset.control,b.dataset.id)));
  if(oldInput){node().querySelector('#operator-token').replaceWith(oldInput);if(focused)oldInput.focus();}
}
export async function refreshMitigation() {
  if(busy)return;
  const requestVersion=++version;
  // Do not erase an operator's in-progress token while they are typing.
  try {
    const r=await fetch('/api/mitigation',{cache:'no-store',signal:AbortSignal.timeout(4000)});
    if(!r.ok)throw new Error(`Enforcement endpoint ${r.status}`);
    const d=await r.json();
    if(d.schema_version!=='1'||!Array.isArray(d.records)||!d.capabilities||!['current','stale','unavailable'].includes(d.freshness))throw new Error('Invalid enforcement response');
    if(requestVersion!==version)return;
    render(d);
  }catch(e){if(requestVersion===version)clearMitigation(`Enforcement unavailable: ${e.message}. No controls or current-protection claim.`);}
}
async function control(operation,block_id) {
  if(busy||!latest)return;
  const token=node().querySelector('#operator-token').value;
  if(!token){document.getElementById('control-result').textContent='Enter the operator token supplied by the local enforcement owner.';return;}
  busy=true;version++;
  const controlVersion=version;
  node().querySelectorAll('button').forEach(b=>b.disabled=true);
  try {
    const r=await fetch('/api/mitigation/control',{method:'POST',headers:{'Content-Type':'application/json','Authorization':`Bearer ${token}`,'Idempotency-Key':crypto.randomUUID()},body:JSON.stringify({operation,block_id,run_id:latest.run_id}),signal:AbortSignal.timeout(4000)});
    const d=await r.json();
    if(controlVersion!==version)return;
    if(!r.ok)throw new Error(d.message??`Control request ${r.status}`);
    outcome=d.success?'Backend confirmed the requested operation. Existing blocks retain their expiry when automatic mode is disabled.':`Operation failed: ${d.error??'unconfirmed result'}`;
    render(d.snapshot);
  }catch(e){if(controlVersion===version)clearMitigation(`Control outcome unavailable: ${e.message}. Inspect owner state before any retry.`);}
  finally{busy=false;}
}
