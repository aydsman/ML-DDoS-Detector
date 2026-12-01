from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest
from ddos_detector.api import create_app
from ddos_detector.mitigation_api import MitigationController
from ddos_detector.firewall import FirewallAdapter, FirewallScope
from ddos_detector.firewall_contract import BlockRequest
from test_firewall import FakeFirewall

TOKEN='test-operator-token-not-a-real-secret-123456'

def setup():
    now=[1000.0]
    transport=FakeFirewall()
    adapter=FirewallAdapter(transport,FirewallScope('enp0s8','10.10.10.10',(),True),
        clock=lambda:datetime.fromtimestamp(now[0],timezone.utc))
    runtime=SimpleNamespace(adapter=adapter,mode='automatic')
    def set_mode(mode):runtime.mode=mode
    runtime.set_mode=set_mode
    controller=MitigationController(adapter,runtime,'run-1',clock=lambda:now[0])
    adapter.apply(BlockRequest('block-1','10.10.10.30','fixture',10))
    controller.publish()
    return now,transport,adapter,runtime,controller,TestClient(create_app(mitigation=controller,control_token=TOKEN))

def command(client,operation='remove',key='operation-1',**changes):
    return client.post('/api/mitigation/control',json={'operation':operation,'block_id':'block-1','run_id':'run-1',**changes},
        headers={'Authorization':'Bearer '+TOKEN,'Idempotency-Key':key})

def test_default_is_unavailable_and_no_mutations():
    c=TestClient(create_app())
    assert c.get('/api/mitigation').json()['capabilities']=={'remove':False,'disable_automatic':False}
    assert command(c).status_code==503

def test_authorization_origin_run_and_staleness():
    now,t,a,r,bridge,c=setup()
    assert c.post('/api/mitigation/control',json={}).status_code==401
    assert c.post('/api/mitigation/control',json={},headers={'Authorization':'Bearer '+TOKEN,'Origin':'https://other.test'}).status_code==403
    assert command(c,run_id='old').status_code==409
    now[0]+=6
    assert c.get('/api/mitigation').json()['freshness']=='stale'
    assert command(c).status_code==409
    assert not t.removed

def test_removal_confirmed_and_idempotent():
    now,t,a,r,b,c=setup()
    result=command(c)
    assert result.status_code==200 and result.json()['success']
    assert result.json()['snapshot']['records'][0]['state']=='removed'
    assert command(c).json()==result.json()
    assert len(t.removed)==1
    assert command(c,operation='disable').status_code==409

def test_failed_removal_does_not_claim_absence():
    now,t,a,r,b,c=setup();t.remove_error=RuntimeError('denied')
    data=command(c).json()
    assert not data['success'] and data['rule_state']=='installed'
    assert data['snapshot']['records'][0]['state']=='failed'
    assert a.reserved_count==1

def test_expiry_requires_verified_absence_and_fresh_publication():
    now,t,a,r,b,c=setup();now[0]+=11
    # Wall clock passing alone never fabricates expired state.
    assert b.snapshot()['records'][0]['state']=='applied'
    a.expire_due();b.publish()
    assert b.snapshot()['records'][0]['state']=='expired'

def test_disable_acknowledges_runtime_and_keeps_existing_rule():
    now,t,a,r,b,c=setup()
    data=command(c,'disable').json()
    assert data['success'] and r.mode=='monitor_only'
    assert a.reserved_count==1 and not t.removed
    assert not data['snapshot']['capabilities']['disable_automatic']

def test_unknown_callback_outcome_is_not_reexecuted():
    now,t,a,r,b,c=setup();calls=[]
    def fail(mode):calls.append(mode);raise RuntimeError('owner failed')
    r.set_mode=fail
    assert command(c,'disable').status_code==503
    assert command(c,'disable').json()['success'] is False
    assert len(calls)==1

def test_opt_in_requires_operator_token():
    *_,bridge,c=setup()
    with pytest.raises(ValueError):create_app(mitigation=bridge)
