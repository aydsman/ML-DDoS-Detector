# Dashboard and report assembly

Owner: Aadi. Prepared with Codex, December 1, 2026, for the W5 draft. Technical review and final course-format acceptance are pending.

The frontend uses plain HTML, CSS and browser JavaScript with native SVG charts. Overview, Traffic, Detections and Blocks share a validated data-loading path. Mock data is visibly labelled; the API mode requests four endpoints and uses measurement freshness/source headers. It does not infer capture readiness from the response assembly time. Periodic requests run sequentially, and a rejected candidate preserves the last successful snapshot with a stale warning. Source changes clear records from the former source.

Charts retain packets/s and IP bytes/s as separate quantities, preserve unavailable values and unobserved gaps, and expose exact recorded values. Detection rows distinguish aggregate scope from source attribution. Source events reference aggregate scores rather than claiming a separate per-source classifier. Block history never establishes current protection solely from an installation timestamp or a planned expiry.

The W4 follow-up is PR #68. It adds an opt-in lifecycle/control bridge, operator authorization, matching-run/freshness checks, idempotency and a separate lifecycle panel. Its browser verification uses a labelled simulated transport. Connection to the accepted enforcement owner and independent Linux acceptance remain pending; it is not a completed live mitigation experiment. The report presents the accepted monitor-only path and identifies this follow-up separately.

For W5, the assembled draft combines Ayden's architecture/model contribution, Vince's infrastructure/capture contribution, Mujtaba's workload/firewall contribution and Ali's method/results contribution. Figure captions separate mock UI screenshots, architecture illustration and measured benign service data. The assembly retains the distinction between S2 validation, laptop inference timing, archived benign integration, bounded policy-session review and absent final S3/four-mode outcomes.

Review sources: [report](../project-report-draft.md), [API contract](../api-contract.md), [frontend operation](../../frontend/README.md), [setup guide](../setup-user-guide.md), [W5 acceptance map](../w5-assembly-checklist.md). Each author retains responsibility for the accuracy of their own technical contribution. Aadi coordinates consistency and editing rather than certifying missing experiments.
