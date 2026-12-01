"""Loopback UI verification with a simulated adapter, NEVER a real firewall."""
import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
import uvicorn
from ddos_detector.api import create_app
from ddos_detector.firewall import FirewallAdapter, FirewallScope
from ddos_detector.firewall_contract import BlockRequest, RuleState
from ddos_detector.mitigation_api import MitigationController

class Simulation:
    def __init__(self):self.rules=set()
    def apply(self,r,s):self.rules.add(r.block_id)
    def verify(self,r,s):return RuleState.INSTALLED if r.block_id in self.rules else RuleState.ABSENT
    def remove(self,r,s):
        if r.block_id=='failed-demo':raise RuntimeError('Simulated removal failure')
        self.rules.discard(r.block_id)

def app():
    adapter=FirewallAdapter(Simulation(),FirewallScope('enp0s8','10.10.10.10',(),True))
    runtime=SimpleNamespace(adapter=adapter,mode='automatic')
    runtime.set_mode=lambda mode:setattr(runtime,'mode',mode)
    bridge=MitigationController(adapter,runtime,'simulation-only',simulated=True)
    for index,block_id in enumerate(('applied-demo','failed-demo','removed-demo')):
        request=BlockRequest(block_id,f'10.10.10.{30+index}','SIMULATION ONLY')
        adapter.apply(request)
        if block_id!='applied-demo':adapter.remove(request)
    bridge.publish()
    result=create_app(mitigation=bridge,control_token='simulation-only-token-not-for-live-123456')
    @asynccontextmanager
    async def lifespan(app):
        def owner_tick():
            with bridge.lock:adapter.expire_due();bridge.publish()
        async def tick():
            while True:
                await asyncio.to_thread(owner_tick)
                await asyncio.sleep(1)
        task=asyncio.create_task(tick())
        try:yield
        finally:
            task.cancel()
            try:await task
            except asyncio.CancelledError:pass
    result.router.lifespan_context=lifespan
    return result

if __name__=='__main__':uvicorn.run(app(),host='127.0.0.1',port=8004)
