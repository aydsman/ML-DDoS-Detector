# W4 mitigation views and controls

Implementation review draft, December 1. This branch adds a backend bridge and UI, not independent Linux acceptance or approval of automatic-policy settings. No real firewall operation was run during this work.

## Implemented behavior

- GET `/api/mitigation` exposes versioned owner-run status, publication time/freshness, mode, capabilities and at most 300 latest-per-action lifecycle records. This is a bounded action summary, not the complete chronological audit. The adapter journal remains the audit source.
- Records distinguish applied, failed, expired and removed from observed installed/absent/unknown. A failed removal can leave an installed rule. Expiry is only reported after an expire operation observes absence.
- POST `/api/mitigation/control` accepts `operation` (`remove` or `disable`), `run_id`, and `block_id` for removal. Required headers: bearer operator token and an 8–128 character `Idempotency-Key`. No automatic-enable or block-install endpoint exists.
- Controls require a current owner publication (five-second default), matching run and token. Cross-origin requests are rejected. Default API startup has no controller and no controls. It returns unavailable capabilities, not invented success.
- Duplicate keys return the same operation outcome with a newly assessed owner snapshot/freshness; conflicting reuse fails. A cached success never makes old observations current again. The run retains 1,000 keys, then rejects new commands. An unknown callback outcome is reserved before mutation, so the same key cannot silently repeat it.
- Confirmed manual removal resets that source's policy streak; installed or unknown outcomes retain the reservation and do not reset it. A live runtime must supply `runtime.policy.reset(source_ip)` before the bridge can be connected.
- Retained identity details are limited to current reservations plus the latest 300 action summaries, ordered by their most recent observation. The adapter's journal remains the full audit source.
- Disable calls the existing runtime's `set_mode('monitor_only')`. Existing rules retain original deadlines and continue owner polling. It does not imply all sources are unblocked.
- The UI isolates lifecycle observations from historical v1 block records. It shows errors, stale/unavailable state and explicit simulation provenance. The operator token is memory-only and is never stored in browser storage or included in URLs. A source switch clears it. Repeated polling preserves the token input and focus.

## Integrate with the single runtime owner

Ayden/Mujtaba must wire the bridge into their accepted enforcement runtime rather than creating a second `FirewallState`/transport owner. This code does not merge or approve draft #47.

```python
from ddos_detector.mitigation_api import MitigationController
from ddos_detector.api import create_app

# runtime and adapter already exist, are reconciled, and have approved scope.
bridge = MitigationController(adapter, runtime, run_id)
with bridge.lock:
    runtime.tick()
    bridge.publish()
app = create_app(store, mitigation=bridge, control_token=operator_token)

# ALL producer tick/handle/set_mode work must use this same bridge.lock.
# Continue tick/expiry and publication regularly even when no packets arrive.
```

Use a cryptographically random operator token of at least 32 characters, provided through a trusted local channel. Bind only loopback or the existing authenticated SSH tunnel. Do not reuse the simulation token for real deployment. Do not expose this HTTP service to a network. Each process restart needs a new unique run ID and token; idempotency is in-memory within that run, while the adapter journal retains mutation state. Reconcile before publishing after restart. The producer must keep the firewall owner alive through polling/cleanup even after capture stops.

Control work runs in a worker thread under the shared gate, so a slow control does not block the API event loop. Producer work must likewise stay outside that event loop. A control can wait behind an owner operation. On timeout the browser retains previous lifecycle evidence as unavailable and disables controls; inspect fresh owner state before retrying. Do not interpret an HTTP failure as confirmed absence. Control errors return `code` and `message`; verified adapter failures return HTTP 200 with `success: false`, observed rule state and detail.

## Local simulation and checks

```powershell
.\.venv\Scripts\python.exe -m tools.preview_mitigation
```

Open `http://127.0.0.1:8004/frontend/?source=api#blocks`. All lifecycle records in this process are simulated. The simulation-only token is `simulation-only-token-not-for-live-123456`. Test disable, successful removal and forced removal failure. This tool uses no Linux transport and cannot modify a firewall. Stop with Ctrl+C.

The API's monitor cards remain empty/monitor-only in this harness, while the separate lifecycle panel identifies the simulated owner. They are independent fixtures, not an integrated live run. Never use screenshots of this harness as mitigation results.

Backend tests cover unavailable defaults, authorization, origin, wrong run, stale state, idempotency/conflict, confirmed removal, failed removal retaining installed state, confirmed expiry, disable preserving rules and unknown outcomes. Browser checks verified disable acknowledgement, successful unblock and forced failure with simulation labels.

Owner regression checks also cover stale cached responses, confirmed-removal streak resets, bounded identities, continued health responses during a blocked control, and fail-closed owner wiring. Run the frontend lifecycle checks together with the existing suite:

```sh
node --test tests/frontend-api.mjs tests/frontend-validation.mjs tests/frontend-status.mjs tests/frontend-graphs.mjs tests/frontend-refresh.mjs tests/frontend-mitigation.mjs
```

These verify age-sensitive labels, strict capability/state validation and retention of old lifecycle evidence after a connection failure. They are simulation/software checks, not real Linux lifecycle acceptance.

## Required before W4 is Done

- Ayden/Mujtaba review this contract, locking/lifecycle ownership and connect the bridge to the accepted runtime.
- Vince/Mujtaba verify in the isolated Linux lab: applied rule, failed install/removal, expiry without new traffic, restart reconciliation, manual unblock and disable-automatic while existing rules remain tracked.
- Confirm observations, protected-client/management access and errors against the real journal and nftables state. Keep exact revision and evidence.
- Ali reviews results and requested control behavior. Until then the Trello card stays Review/testing, not Done.
