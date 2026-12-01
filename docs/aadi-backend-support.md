# Backend support required for mitigation views and controls

Prepared by Aadi with Codex, December 1, 2026. Technical review request for Ayden and Mujtaba. This is a proposed contract, not implemented endpoints or approved enforcement policy.

## Current implementation and gap

The merged API exposes GET health, metrics, detections and blocks. The monitor store reports firewall unavailable and returns an empty block list. `FirewallResult` and `FirewallState.events()` exist in the adapter, but their observations are not connected to that store. No supported HTTP mutation routes exist. Therefore Aadi cannot truthfully display current protection or wire manual unblock/disable buttons yet. W4 remains incomplete.

## Required backend decisions

| Need | Proposed minimum response or behavior | Owner |
| --- | --- | --- |
| Enforcement identity | Stable action ID, run ID, sequence, source, reason, requesting detection ID, operation, UTC event time | Ayden and Mujtaba |
| Verified lifecycle | Separate requested/applied/failed/expired/removed states from observed installed/absent/unknown; provide last verification time, planned expiry and error code | Mujtaba |
| Current protection | A freshly verified installed observation in the active run; expired deadline alone never means absent. Include observation freshness and provenance | Both |
| History | Read-only bounded event history, deterministic order, cursor and retention/truncation signals; historical records shown separately from current verification | Ayden |
| Manual unblock | Proposed POST /api/blocks/{id}/remove, idempotency key and expected run/revision; return operation ID and pending result, then verified absence or structured failure | Both |
| Disable automatic mode | Proposed POST /api/mitigation/mode with monitor_only; acknowledge persisted/effective mode and time. Decide how in-flight requests and existing rules are handled | Ayden |
| Capabilities | Explicit allowed operations, authorization, mode and adapter readiness; hide/disable controls unless supported for this run | Ayden |
| Failure semantics | HTTP status plus stable code, readable message, retryability and operation ID; reject stale/foreign IDs and duplicate conflicts without implying success | Both |
| Access boundary | Same-origin local control service, trusted operator authorization and CSRF/origin protection; no unauthenticated network exposure | Ayden |

The route names above are proposals for agreement. Existing response schema v1 must not silently change meaning. Add a versioned response or reviewed additive fields and examples for every state, including uncertain verification and post-restart recovery.

## Frontend acceptance after agreement

1. Connect the adapter's confirmed results through one state owner; do not launch another adapter/database owner from the UI.
2. Receive examples for applied, failed, planned-expiry, confirmed-expired/removed, unknown, stale, historical, and unavailable states.
3. Show requested operations as pending. Refreshing an operation must preserve its identity and not resubmit it.
4. Disable buttons on stale/unavailable capability information and during that operation. Show failure/retry detail without clearing earlier evidence.
5. Verify on Linux: install, removal failure, expiry without new packets, restart reconciliation, disable-automatic acknowledgement and protected-client access. Keep the audit record and exact revision.
6. Only mark W4 complete after independent runtime verification and technical review. The current demo remains monitor-only.
