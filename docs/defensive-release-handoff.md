# Defensive release handoff

This is the current defensive handoff for the integrated detector and supersedes older statements that the dashboard connection or shutdown check is still pending.

## Integrated runtime and dashboard

PR [#68](https://github.com/aydsman/ML-DDoS-Detector/pull/68) connects capture, scoring, policy, and enforcement to one runtime. The Overview, Traffic, Detections, and Blocks views share the API state from that runtime. The mitigation controls use the runtime's shared adapter and lock; a requested change is not the same as a confirmed firewall result.

Committed defaults remain monitor-only. Moving to automatic enforcement requires independently verified local policy settings and an approved allowlist. Simulated firewall tests, historical replay, and live defensive observations are different kinds of evidence and should be labeled accordingly.

## Verified QA and scope

- The December 6 package check on `6e00169` covered install, startup, all four live dashboard views, confirmed manual unblock, and cleanup. It found F1: two mitigation controls could remain enabled after the dashboard data became stale.
- The affected checks were repeated at `7ba2e69`. The frontend suite passed 44/44. [Vince's live shutdown check](https://github.com/aydsman/ML-DDoS-Detector/issues/74#issuecomment-7505353834) passed: after ordinary shutdown both controls were disabled, the lifecycle showed unavailable/unknown, and cleanup left no runtime-owned rules. The retest used no client or attack traffic.
- The recorded test archive checksum is `69a1af51…1272471` (abbreviated in the evidence). All 227 files matched that commit. This is an earlier tested archive, not a checksum for the final release archive.
- The lab acceptance is scoped to the cases reported in [#51](https://github.com/aydsman/ML-DDoS-Detector/issues/51) and [#74](https://github.com/aydsman/ML-DDoS-Detector/issues/74). It does not establish broad false-blocking rates or distributed-traffic performance.

For a defensive walkthrough, use the recorded dashboard replay, distinguish historical data from live status, and show that management controls are unavailable when the data is stale. For packaging, record the exact release revision and the SHA-256 of the archive actually distributed; never reuse the earlier test checksum.
