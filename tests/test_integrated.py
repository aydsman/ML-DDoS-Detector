"""Actual policy/adapter/API composition with an injected in-memory transport."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import json

from fastapi.testclient import TestClient
import pytest

from ddos_detector.api import DashboardStore, create_app, utc_timestamp
from ddos_detector.config import FEATURE_NAMES
from ddos_detector.enforcement import Enforcement, SourcePolicy
from ddos_detector.firewall import FirewallAdapter
from ddos_detector.integrated import DashboardOwner, EnforcementDashboardStore
from ddos_detector.mitigation_api import MitigationController
from test_enforcement import Rules, scope, settings, window
from test_mitigate import runtime, arguments, write_config

TOKEN = 'fixture-only-operator-token-never-a-real-secret'


def setup(history=300):
    now = [100.0]
    transport = Rules()
    adapter = FirewallAdapter(transport, scope(), clock=lambda: datetime.fromtimestamp(now[0], timezone.utc))
    holder = {}

    def emit(event):
        holder['store'].policy_event({'logged_at': utc_timestamp(now[0]), **event})

    runtime = Enforcement(SourcePolicy(settings(), scope()), emit, mode='automatic', adapter=adapter)
    bridge = MitigationController(adapter, runtime, 'test-run', clock=lambda: now[0])
    store = EnforcementDashboardStore(bridge, clock=lambda: now[0], history_limit=history)
    holder['store'] = store
    owner = DashboardOwner(bridge, store)
    client = TestClient(create_app(store, mitigation=bridge, control_token=TOKEN))
    owner.handle({'record_type': 'monitor_status', 'monitor_only': False, 'logged_at': 100,
                  'status': 'started', 'source_mode': 'live',
                  'data_kind': 'reviewed_packet_windows', 'model_sha256': 'fixture-model'})
    return now, transport, adapter, owner, store, client


def feed(now, owner, start):
    now[0] = start + 1.05
    event, record = window(start)
    features = dict.fromkeys(FEATURE_NAMES, 0.0)
    features.update(packet_rate=record.packet_count, byte_rate=record.packet_count * 40)
    record = replace(record, vector=tuple(features[name] for name in FEATURE_NAMES))
    event.update(record_type='window', monitor_only=False, logged_at=now[0],
                 attack_score=0.9, decision_threshold=0.5, scoring_s=0.001,
                 data_kind='reviewed_packet_windows', model_sha256='fixture-model')
    owner.handle(event, record)


def command(client, operation='remove', block_id=None, key='test-operation-1'):
    return client.post('/api/mitigation/control',
        json={'operation': operation, 'block_id': block_id, 'run_id': 'test-run'},
        headers={'Authorization': 'Bearer ' + TOKEN, 'Idempotency-Key': key})


def test_actual_policy_requests_confirmed_blocks_and_four_v1_views():
    now, transport, adapter, owner, store, client = setup()
    for start in (100, 101, 102):
        feed(now, owner, start)
    health = client.get('/api/health')
    assert health.headers['X-Dashboard-Source'] == 'live'
    assert health.headers['X-Dashboard-Data-Kind'] == 'reviewed_packet_windows'
    assert health.json()['mitigation_mode'] == 'automatic'
    assert health.json()['firewall_status'] == 'available'
    assert len(client.get('/api/metrics').json()['points']) == 3
    detections = client.get('/api/detections').json()['detections']
    sources = [row for row in detections if row['scope'] == 'source']
    assert len(sources) == 3 and sources[0]['decision'] == 'block_requested'
    assert sources[0]['attack_score'] == 0.9 and sources[0]['source_ip'] == '10.10.10.30'
    assert sources[0]['attribution']['share_basis'] == 'all_selected_packets'
    assert all(row['aggregate_detection_id'] in {a['id'] for a in detections} for row in sources)
    blocks = client.get('/api/blocks').json()['blocks']
    assert len(blocks) == len(transport.installs) == 1
    assert blocks[0]['id'] == adapter.confirmed_blocks[0].request.block_id
    assert blocks[0]['blocked_at'].endswith('Z') and blocks[0]['expires_at'].endswith('Z')


def test_controls_update_same_runtime_and_retained_original_deadline():
    now, transport, adapter, owner, store, client = setup()
    for start in (100, 101, 102): feed(now, owner, start)
    block = adapter.confirmed_blocks[0]
    assert command(client, 'disable').json()['success']
    assert owner.runtime.mode == 'monitor_only' and adapter.reserved_count == 1
    assert client.get('/api/health').json()['mitigation_mode'] == 'monitor_only'
    feed(now, owner, 103)
    assert len(transport.installs) == 1 and adapter.confirmed_blocks[0].expires_at == block.expires_at
    response = command(client, block_id=block.request.block_id, key='remove-operation-1')
    assert response.json()['rule_state'] == 'absent'
    assert client.get('/api/blocks').json()['blocks'] == []
    assert owner.policy._streaks == {}


def test_failed_removal_retains_confirmed_rule_and_error_until_observed_absent():
    now, transport, adapter, owner, store, client = setup()
    for start in (100, 101, 102): feed(now, owner, start)
    transport.fail_remove = True
    response = command(client, block_id=adapter.pending_requests[0].block_id)
    assert not response.json()['success'] and adapter.reserved_count == 1
    assert client.get('/api/health').json()['firewall_status'] == 'error'
    assert len(client.get('/api/blocks').json()['blocks']) == 1
    transport.fail_remove = False
    now[0] += 301
    owner.tick()
    assert client.get('/api/blocks').json()['blocks'] == []


def test_stale_and_stopped_producer_do_not_claim_current_control_or_protection():
    now, transport, adapter, owner, store, client = setup()
    feed(now, owner, 100)
    now[0] += 6
    assert client.get('/api/health').headers['X-Dashboard-Freshness'] == 'stale'
    assert not client.get('/api/mitigation').json()['capabilities']['remove']
    owner.cleanup()
    assert client.get('/api/mitigation').json()['freshness'] == 'unavailable'
    assert client.get('/api/health').json()['firewall_status'] == 'unavailable'
    assert command(client, 'disable').status_code == 409


def test_bounded_source_history_never_dangles_and_missing_windows_stay_missing():
    now, _, _, owner, store, client = setup(history=2)
    for start in (100, 101, 104): feed(now, owner, start)
    rows = client.get('/api/detections').json()['detections']
    assert len(rows) == 4
    ids = {row['id'] for row in rows if row['scope'] == 'aggregate'}
    assert all(row['aggregate_detection_id'] in ids for row in rows if row['scope'] == 'source')
    assert [point['window_start'] for point in client.get('/api/metrics').json()['points']] == [utc_timestamp(101), utc_timestamp(104)]


def test_default_store_and_recorded_import_still_reject_automatic_events():
    with pytest.raises(ValueError, match='monitor-only'):
        DashboardStore().ingest({'monitor_only': False, 'logged_at': 0})
    with pytest.raises(ValueError, match='monitor-only'):
        DashboardStore.from_audit_log([json.dumps({'monitor_only': False})])


def test_cli_wires_actual_monitor_policy_api_and_cleanup(tmp_path, runtime, monkeypatch):
    from ddos_detector import capture, integrated, mitigate
    config, _ = write_config(tmp_path)
    token = tmp_path / 'operator-token'
    token.write_text(TOKEN)
    captured = {}

    @contextmanager
    def server(store, bridge, supplied_token, port):
        assert supplied_token == TOKEN and port == 8899
        with TestClient(create_app(store, mitigation=bridge, control_token=TOKEN)) as client:
            captured['client'] = client
            yield
            captured['final'] = client.get('/api/mitigation').json()

    original = capture.capture_frames
    def frames(*args, **kwargs):
        assert kwargs.get('stats') is not None
        yield from original(*args, **kwargs)
        client = captured['client']
        captured['metrics'] = client.get('/api/metrics').json()
        captured['blocks'] = client.get('/api/blocks').json()
        captured['detections'] = client.get('/api/detections').json()

    monkeypatch.setattr(integrated, 'dashboard_server', server)
    monkeypatch.setattr(capture, 'capture_frames', frames)
    args = arguments(config, tmp_path / 'run.jsonl', tmp_path / 'state.sqlite')
    assert mitigate.main(args + ['--dashboard-port', '8899', '--control-token-file', str(token)]) == 0
    assert captured['metrics']['points']
    assert len(captured['blocks']['blocks']) == 1
    assert any(row['scope'] == 'source' for row in captured['detections']['detections'])
    assert captured['final']['freshness'] == 'unavailable' and not runtime.rules
    rows = [json.loads(line) for line in (tmp_path / 'run.jsonl').read_text().splitlines()]
    assert all(row['monitor_only'] is False for row in rows if row['record_type'] in ('monitor_status', 'window'))
    assert TOKEN not in (tmp_path / 'run.jsonl').read_text()


@pytest.mark.parametrize('problem', ['missing_token', 'short_token', 'wrong_model', 'replay'])
def test_cli_dashboard_gates_fail_before_firewall_access(tmp_path, runtime, problem):
    from ddos_detector import mitigate
    config, doc = write_config(tmp_path)
    token = tmp_path / 'token'
    token.write_text('short' if problem == 'short_token' else TOKEN)
    log = tmp_path / 'never.jsonl'
    args = arguments(config, log, tmp_path / 'state.sqlite') + ['--dashboard-port', '8899']
    if problem != 'missing_token':
        args += ['--control-token-file', str(token)]
    if problem == 'wrong_model':
        doc['model_sha256'] = 'another-model'
        config.write_text(json.dumps(doc))
    if problem == 'replay':
        args[:2] = ['--replay', 'unused.pcap']
    assert mitigate.main(args) == 2
    assert not runtime.installs and not log.exists()
