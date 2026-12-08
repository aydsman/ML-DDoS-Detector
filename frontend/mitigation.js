// This view never turns monitor-only history into a claim of active protection.
const esc=v=>String(v??'Unknown').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let latest=null, busy=false, version=0, outcome='', signature='';
const node=()=>document.getElementById('mitigation-panel');
export function validateMitigationSnapshot(data) {
  const stamp=value=>typeof value==='string' && Number.isFinite(Date.parse(value));
  if(!data || data.schema_version!=='1' || !Array.isArray(data.records) || data.records.length>300 ||
    !['current','stale','unavailable'].includes(data.freshness) ||
    !['none','current_owner','simulated_owner'].includes(data.provenance) ||
    !['unknown','automatic','monitor_only'].includes(data.mode) ||
    typeof data.history_truncated!=='boolean' || !data.capabilities ||
    typeof data.capabilities.remove!=='boolean' || typeof data.capabilities.disable_automatic!=='boolean' ||
    (data.run_id!==null && (typeof data.run_id!=='string' || !data.run_id.trim())) ||
    (data.observed_at!==null && !stamp(data.observed_at))) throw new Error('Invalid enforcement response');
  if(data.freshness==='current' && (!data.run_id || !stamp(data.observed_at) || data.provenance==='none'))
    throw new Error('Missing current enforcement provenance');
  if(data.freshness!=='current' && (data.capabilities.remove || data.capabilities.disable_automatic))
    throw new Error('Controls require current enforcement observations');
  for(const row of data.records) {
    if(!row || typeof row.block_id!=='string' || !row.block_id.trim() ||
      !['applied','failed','expired','removed'].includes(row.state) ||
      !['installed','absent','unknown'].includes(row.rule_state) || !stamp(row.observed_at) ||
      (row.source_ip!=null && typeof row.source_ip!=='string') ||
      (row.error!=null && typeof row.error!=='string') ||
      (row.expires_at!=null && !stamp(row.expires_at))) throw new Error('Invalid lifecycle record');
  }
  return data;
}
export function clearMitigation(message='Enforcement controls unavailable for mock data') {
  version++;latest=null;
  outcome='';
  signature='';
  node().innerHTML=`<h3>Enforcement lifecycle</h3><p>${esc(message)}</p>`;
}
function render(data) {
  latest=data;
  const current=data.freshness==='current' && ['current_owner','simulated_owner'].includes(data.provenance);
  const tokenDisabled=!current || !(data.capabilities.remove || data.capabilities.disable_automatic);
  const recent=data.records.map(row=>{const age=Date.now()-Date.parse(row.observed_at);return current && age>=0 && age<=5000;});
  const nextSignature=JSON.stringify({data,outcome,recent},(key,value)=>key==='observed_at'?undefined:value);
  if(nextSignature===signature){
    node().querySelectorAll('[data-observed]').forEach((cell,i)=>cell.textContent=data.records[i].observed_at);
    return;
  }
  signature=nextSignature;
  const oldInput=node().querySelector('#operator-token');
  const focused=oldInput && document.activeElement===oldInput;
  latest=data;
  const simulated=data.provenance==='simulated_owner';
  node().innerHTML=`<h3>Enforcement lifecycle${simulated?' · SIMULATION':''}</h3><p>${simulated?'SIMULATED FIREWALL — no real protection or firewall operations. ':''}${esc(data.freshness)} · ${esc(data.mode)} · run ${esc(data.run_id)}. These observations are separate from the snapshot block history above.</p>
    <p>Expiry is a planned deadline. Only verified absence confirms removal. Stale observations do not prove current protection.</p>
    <label>Operator token <input id="operator-token" type="password" autocomplete="off" placeholder="Required for controls" ${tokenDisabled?'disabled':''}></label>
    <button data-control="disable" ${!current||!data.capabilities.disable_automatic?'disabled':''}>Disable automatic mitigation</button>
    <p id="control-result" role="status">${esc(outcome||'No control request made.')}</p>
    ${data.records.length?`<div class="table-wrap"><table><thead><tr><th>Action</th><th>Lifecycle</th><th>Observed rule</th><th>Verified at</th><th>Error</th><th>Control</th></tr></thead><tbody>${data.records.map((r,index)=>{
      const verified=recent[index];
      return `<tr><td>${esc(r.block_id)}<small>${esc(r.source_ip)}</small></td><td>${esc(r.state)}</td><td>${esc(r.rule_state)}${simulated?' · simulated':verified?' · recent observation':' · historical/unverified now'}</td><td data-observed>${esc(r.observed_at)}</td><td>${esc(r.error??'None')}</td><td><button data-control="remove" data-id="${esc(r.block_id)}" ${!current||!data.capabilities.remove||r.rule_state==='absent'?'disabled':''}>Unblock</button></td></tr>`;
    }).join('')}</tbody></table></div>`:'<p>No lifecycle observations supplied. This does not prove protection.</p>'}
    ${data.history_truncated?'<p>History truncated to the latest 300 action records.</p>':''}`;
  node().querySelectorAll('[data-control]').forEach(b=>b.addEventListener('click',()=>control(b.dataset.control,b.dataset.id)));
  if(oldInput){
    oldInput.disabled=tokenDisabled;
    node().querySelector('#operator-token').replaceWith(oldInput);
    if(focused && !tokenDisabled)oldInput.focus();
  }
}
function unavailable(message) {
  if(!latest){clearMitigation(message);return;}
  outcome=message;
  render({...latest,freshness:'unavailable',mode:'unknown',capabilities:{remove:false,disable_automatic:false}});
}
export function invalidateMitigation() {
  // An older successful request must not restore controls after the dashboard loses its snapshot.
  version++;
  unavailable('Enforcement unavailable: dashboard API data is not current. No controls or current-protection claim.');
}
export async function refreshMitigation() {
  if(busy)return;
  const requestVersion=++version;
  // Do not erase an operator's in-progress token while they are typing.
  try {
    const r=await fetch('/api/mitigation',{cache:'no-store',signal:AbortSignal.timeout(4000)});
    if(!r.ok)throw new Error(`Enforcement endpoint ${r.status}`);
    const d=await r.json();
    validateMitigationSnapshot(d);
    if(requestVersion!==version)return;
    render(d);
  }catch(e){if(requestVersion===version)unavailable(`Enforcement unavailable: ${e.message}. No controls or current-protection claim.`);}
}
async function control(operation,block_id) {
  if(busy||!latest)return;
  if(latest.freshness!=='current' || !(operation==='remove'?latest.capabilities.remove:latest.capabilities.disable_automatic))return;
  const token=node().querySelector('#operator-token').value;
  if(!token){document.getElementById('control-result').textContent='Enter the operator token supplied by the local enforcement owner.';return;}
  busy=true;version++;
  const controlVersion=version;
  const runId=latest.run_id, requestId=crypto.randomUUID();
  node().querySelectorAll('button').forEach(b=>b.disabled=true);
  try {
    const r=await fetch('/api/mitigation/control',{method:'POST',headers:{'Content-Type':'application/json','Authorization':`Bearer ${token}`,'Idempotency-Key':requestId},body:JSON.stringify({operation,block_id,run_id:runId}),signal:AbortSignal.timeout(4000)});
    const d=await r.json();
    if(controlVersion!==version)return;
    if(!r.ok)throw new Error(d.message??`Control request ${r.status}`);
    if(typeof d.success!=='boolean' || d.run_id!==runId || d.operation_id!==requestId)throw new Error('Invalid control acknowledgement');
    validateMitigationSnapshot(d.snapshot);
    outcome=d.success?'Backend confirmed the requested operation. Existing blocks retain their expiry when automatic mode is disabled.':`Operation failed: ${d.error??'unconfirmed result'}`;
    render(d.snapshot);
  }catch(e){if(controlVersion===version)unavailable(`Control outcome unavailable: ${e.message}. Inspect owner state before any retry.`);}
  finally{busy=false;}
}
