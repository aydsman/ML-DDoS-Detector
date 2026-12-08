"""Same-process dashboard for the existing, explicitly enabled lab owner.

No second adapter, capture, policy, or firewall transport is created here.
"""
from collections import deque
from contextlib import contextmanager
from datetime import datetime
from threading import Thread
import time

from .api import DashboardStore, create_app
from .firewall_cli import report


class EnforcementDashboardStore(DashboardStore):
    """Accept honestly labelled automatic-run events and retain source evidence."""

    def __init__(self, owner, **kwargs):
        super().__init__(monitor_only=False, **kwargs)
        self.owner = owner
        self._sources = deque(maxlen=self._detections.maxlen)

    def policy_event(self, event):
        # Called by Enforcement.emit after the matching aggregate was ingested.
        with self.owner.lock:
            if event.get('record_type') != 'policy_window':
                return
            aggregate_id = f"aggregate-{int(event['window_start'])}"
            aggregate = next((row for row in self._detections if row['id'] == aggregate_id), None)
            if aggregate is None:
                return
            for candidate in event['candidates']:
                self._sources.append({
                    'id': f"source-{int(event['window_start'])}-{candidate['source_ip']}-{candidate['protocol']}",
                    'detected_at': event['logged_at'], 'scope': 'source',
                    'source_ip': candidate['source_ip'], 'attack_score': aggregate['attack_score'],
                    'model_version': aggregate['model_version'], 'aggregate_detection_id': aggregate_id,
                    'decision': 'block_requested' if candidate['decision'] == 'block_requested' else 'alert',
                    'attribution': {**{key: candidate[key] for key in (
                        'protocol', 'packets_per_second', 'syn_per_second', 'packet_share', 'consecutive_windows')},
                        'share_basis': 'all_selected_packets'},
                })

    def snapshot(self, section):
        with self.owner.lock:
            payload, headers = super().snapshot(section)
            state = self.owner.snapshot()
            adapter = self.owner.adapter
            if section == 'health':
                payload['mitigation_mode'] = self.owner.runtime.mode
                payload['firewall_status'] = (
                    'unavailable' if state['freshness'] != 'current' else
                    'error' if adapter.had_failures or report(adapter, include_events=False)['uncertain_block_ids']
                    else 'available')
            elif section == 'blocks':
                # Only adapter-confirmed, latest-observed installations enter v1.
                payload['blocks'] = report(adapter, include_events=False)['blocks']
            elif section == 'detections':
                aggregates = payload['detections']
                ids = {row['id'] for row in aggregates}
                # Never leave a retained source record with an unresolved aggregate.
                payload['detections'] = sorted(
                    aggregates + [row.copy() for row in self._sources if row['aggregate_detection_id'] in ids],
                    key=lambda row: (-datetime.fromisoformat(row['detected_at']).timestamp(), row['id']))
            if headers['X-Dashboard-Freshness'] == 'current' and state['freshness'] != 'current':
                headers['X-Dashboard-Freshness'] = 'stale'
            return payload, headers


class DashboardOwner:
    """Serialize producer work, HTTP controls, state publication and cleanup."""

    def __init__(self, bridge, store):
        self.bridge, self.store = bridge, store
        self.runtime = bridge.runtime
        self.policy = self.runtime.policy
        self.lock = bridge.lock

    def tick(self):
        with self.lock:
            self.runtime.tick()
            self.bridge.publish()

    def handle(self, event, record=None):
        with self.lock:
            self.store.ingest(event, record)
            self.runtime.handle(event, record)
            self.bridge.publish()

    def cleanup(self):
        with self.lock:
            try:
                return self.runtime.cleanup()
            finally:
                self.bridge.publish()
                self.bridge.stop()


@contextmanager
def dashboard_server(store, bridge, token, port):
    """HTTP stays on loopback; use SSH forwarding from another computer."""
    import uvicorn
    server = uvicorn.Server(uvicorn.Config(
        create_app(store, mitigation=bridge, control_token=token), host='127.0.0.1', port=port))
    errors = []

    def serve():
        try:
            server.run()
        except (Exception, SystemExit) as exc:
            errors.append(exc)

    worker = Thread(target=serve, name='enforcement-dashboard', daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and worker.is_alive() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not server.started or errors or not worker.is_alive():
            raise RuntimeError('Dashboard server failed to start')
        yield
    finally:
        server.should_exit = True
        worker.join(timeout=5)
        if worker.is_alive():
            raise RuntimeError('Dashboard server did not finish cleanly')
