"""Opt-in dashboard bridge for one existing enforcement owner.

The producer must hold controller.lock around runtime tick/handle and publish.
No adapter, firewall transport, policy approval or automatic mode is created here.
"""
from collections import OrderedDict
from copy import deepcopy
from datetime import datetime, timezone
from threading import RLock
import time
import math

from .firewall_contract import RuleState


class ControlError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code = status, code
        super().__init__(message)


class MitigationController:
    def __init__(self, adapter, runtime, run_id, *, clock=time.time, stale_after=5, simulated=False):
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError('run_id is required')
        if runtime.adapter is not adapter:
            raise ValueError('Use the existing runtime adapter, never a second owner')
        if type(stale_after) not in (int,float) or not math.isfinite(stale_after) or stale_after<=0:
            raise ValueError('stale_after must be positive and finite')
        self.adapter, self.runtime, self.run_id = adapter, runtime, run_id
        self.clock, self.stale_after = clock, stale_after
        self.provenance = 'simulated_owner' if simulated else 'current_owner'
        self.lock = RLock()
        self._published = None
        self._at = None
        self._requests = OrderedDict()
        self._identities = {}

    def publish(self):
        """Called after owner reconciliation/tick, under the same owner gate."""
        with self.lock:
            requests = {r.block_id:r for r in self.adapter.pending_requests}
            requests.update({b.request.block_id:b.request for b in self.adapter.confirmed_blocks})
            self._identities.update(requests)
            events = self.adapter.audit_records
            latest = {e['block_id']:e for e in events}
            blocks = {b.request.block_id:b for b in self.adapter.confirmed_blocks}
            rows = []
            for block_id, event in latest.items():
                request = self._identities.get(block_id)
                state = ('failed' if not event['success'] else
                         'expired' if event['operation']=='expire' and event['rule_state']=='absent' else
                         'removed' if event['rule_state']=='absent' else 'applied')
                block = blocks.get(block_id)
                rows.append({**event, 'state':state,
                             'source_ip':request.source_ip if request else None,
                             'expires_at':block.expires_at.isoformat() if block else None})
            self._at = self.clock()
            self._published = {'schema_version':'1', 'run_id':self.run_id,
                'observed_at':datetime.fromtimestamp(self._at, timezone.utc).isoformat(),
                'mode':self.runtime.mode, 'records':rows[-300:],
                'history_truncated':len(rows)>300, 'provenance':self.provenance}

    def snapshot(self):
        with self.lock:
            data = deepcopy(self._published) if self._published else {
                'schema_version':'1', 'run_id':self.run_id, 'observed_at':None,
                'mode':'unknown', 'records':[], 'history_truncated':False,
                'provenance':self.provenance}
            fresh = self._at is not None and 0 <= self.clock()-self._at <= self.stale_after
            data['freshness'] = 'current' if fresh else 'stale' if self._at is not None else 'unavailable'
            data['capabilities'] = {'remove':fresh, 'disable_automatic':fresh and data['mode']=='automatic'}
            return data

    def execute(self, operation, block_id, run_id, key):
        with self.lock:
            if run_id != self.run_id:
                raise ControlError(409, 'wrong_run', 'Run changed; refresh before acting')
            if not isinstance(key,str) or not 8 <= len(key) <= 128:
                raise ControlError(400, 'invalid_key', 'An idempotency key of 8–128 characters is required')
            fingerprint=(operation,block_id,run_id)
            if key in self._requests:
                old,result=self._requests[key]
                if old != fingerprint:
                    raise ControlError(409,'key_conflict','Key already used for another action')
                return deepcopy(result)
            if len(self._requests)>=1000:
                raise ControlError(503,'request_limit','Operator request limit reached for this run')
            if self.snapshot()['freshness']!='current':
                raise ControlError(409,'stale_state','Fresh owner observations are required')
            if operation not in ('remove','disable'):
                raise ControlError(400,'unsupported','Unsupported control operation')
            # Reserve before mutation. A raised/unknown outcome cannot be replayed
            # as a second mutation using the same idempotency key.
            unknown={'operation_id':key,'success':False,'error':'Outcome unknown; inspect owner state',
                     'run_id':self.run_id,'snapshot':self.snapshot()}
            self._requests[key]=(fingerprint,deepcopy(unknown))
            if operation=='remove':
                request=next((r for r in self.adapter.pending_requests if r.block_id==block_id),None)
                if request is None:
                    self._requests.pop(key)
                    raise ControlError(404,'unknown_action','No reserved action with that ID in this run')
                result=self.adapter.remove(request)
                response={'operation_id':key,'success':result.success,
                          'rule_state':result.rule_state.value, 'error':result.error}
            elif operation=='disable':
                self.runtime.set_mode('monitor_only')
                response={'operation_id':key,'success':self.runtime.mode=='monitor_only',
                          'mode':self.runtime.mode,'error':None}
            self.publish()
            response.update(run_id=self.run_id, snapshot=self.snapshot())
            self._requests[key]=(fingerprint,deepcopy(response))
            return response
