# Remaining owner-task handoffs — December 1, 2026

This is a work checklist, not final report prose or a claim that any review,
evaluation, rehearsal or submission has occurred. Ayden's W4–W6 cards remain
In progress. Check the current PR head again before approving anything.

## What is ready

- **W4:** rule/MLP baselines, actual-code policy checks, original policy-session
  packet/feature/score recount and attack-load monitor evidence are prepared.
  PR #66 now proposes TCP >300/s OR SYN-only >150/s, UDP >150/s, share >=0.5,
  three consecutive qualifying windows, max age 2 s; ICMP disabled. These are
  review-only narrow-lab proposals, not approved runtime defaults. Real Linux
  policy/firewall acceptance is separate #51 work.
- **W5:** RF 0.5 remains primary; saved MLP 0.5 and strict aggregate >42/s are
  fixed comparisons. All eight staged artifacts were rehashed on December 1
  and match. A private pending operator/revision/output ledger is prepared.
  The actual evaluator refuses the pending freeze before dataset parsing or
  model loading, with or without its confirmation switch. No original S3
  evaluation has been run by this work; see the bounded readiness JSON.
- **W6:** source-checkpoint extraction/regression, labelled synthetic replay,
  four-page/API checks, fallback screenshots and an eight-minute rehearsal
  outline are prepared in #61. The checkpoint is development `174698b`, not a
  final source release incorporating pending PRs. Owner fixes in #54/#61/#62/
  #68 are published for independent review; they are not self-approved.

## Ali

1. Independently review the current #54 clock/exporter fixes and #66's raw
   reconciliation, exact numerical proposal, age budget and limitations.
   Record any disagreement or accept the supported scope explicitly. The old
   comment resolving earlier findings is not current-head approval.
2. Re-review the corrected checksum handoff in #61 and Python setup in #62;
   resolve the existing changes-requested reviews only after checking the fixes.
3. Personally reply to #65 about original S3 runs/results, including failed or
   unsaved attempts. After actual release, independently verify the one final
   evaluation's denominators, exclusions and results for the team's report.
4. Participate in the final claims review and timed rehearsal. A lab-capable
   independent reviewer must also perform #41's current-head Linux start/stop
   retest; coordinate with Vince/Mujtaba if Ali lacks that environment.

## Vince

1. Personally reply to #65. Existing policy PCAPs and the attack-load monitor
   handoff have already been supplied and owner-recounted; do not recreate or
   resend them merely because older checklist text calls them missing.
2. With Mujtaba, verify and record the current interface, protected destination,
   management routes/peers and allowlist, exact code/config/model identities,
   and original run/clock evidence for #51. Real acceptance must use reviewed
   settings and one runtime owner after the approval gates are satisfied.
3. Supply the missing independent current-head #41 Linux start/stop evidence:
   the new direct-monitor run did not exercise those scripts. Keep outcomes
   and limitations rather than treating Windows skips as a Linux pass.
4. Help run the actual integrated demo/rehearsal and retain final evidence
   privately with hashes. Raw captures, VM images and models stay off GitHub.

## Mujtaba

1. Personally reply to #65. With Vince, finish #47/#51's real policy-to-firewall
   acceptance: requested versus confirmed actions, duplicate suppression,
   reservation cap, install/expiry, removal failure, cleanup, restart recovery,
   and protected legitimate-client/management connectivity. Missing/unknown
   outcomes remain unknown; simulation is not live acceptance.
2. Independently review the current #68 control fixes with Aadi and finish the
   accepted single-owner runtime/API connection. Verify cached responses and
   freshness, failed removal, confirmed absence/streak reset, mode changes,
   and truthful UI provenance before accepting integration.
3. Join the demo rehearsal and be ready to explain enforcement behavior and
   its observed limits in Q&A.

## Aadi

1. Personally reply to #65 and independently review the current #68 UI/control
   behavior. Continue with the adopted frontend, preserve all data-state
   warnings and distinguish demo/recorded/live, stale and unknown states.
2. Share/export the actual presentation in an accessible form, including the
   required PowerPoint deliverable. The current private Pages deck is not
   accessible to this review. Align it with one eight-minute presenter and
   the prepared demo/fallback; choose the presenter with the team.
3. Coordinate the **team-authored** final report and collect each member's own
   section. Required format: 10–25 pages, 14-point, single-spaced, one column,
   with introduction/design/implementation/performance and source deliverable
   for the programming option. Do not submit the AI-generated draft as the
   report. Only independently supported final results belong in final tables.
4. Hand the assembled report, deck and package to Ayden/Ali for the final
   technical/claims review and attend the actual rehearsal.

## Ayden and whole-team completion

- Ayden records the actual W4 decision/review reference after independent
  review. The proposal file is deliberately not executable configuration;
  committed defaults remain null/monitor-only in the meantime.
- All four teammates provide their own #65 responses; Ayden's personal "no"
  is already recorded. If anyone has run/viewed S3, preserve the attempt and
  resolve how it affects the held-out claim before proceeding. Then name one
  operator, lock the final reviewed revision and one fresh output, approve
  the real freeze, rehash inputs and run the one planned comparison. No
  retuning or model switch based on S3; Ali reviews all outcomes.
- Ayden writes his final architecture/ML section himself using the verified
  evidence, and supplies the actual Brightspace course/submission link.
- Everyone confirms their own required Brightspace team registration. Verify
  actual upload instructions and deadline time there. The supplied guideline
  says report due **December 9**; December 1 was the team's internal target.
- Select one presenter, perform an actual timed eight-minute rehearsal with
  demo/fallback and Q&A, record defects and rerun changed parts. Save a real
  backup demo recording if used; screenshots are not a completed recording.
- After required peer reviews/merges, test the **actual final revision** and
  build/check the final package. Existing checkpoint tests do not certify
  future merged changes. Record the package identity and real submission
  receipt before marking the release/submission complete.

## References

- [W4 evidence/proposal, PR #66](https://github.com/aydsman/ML-DDoS-Detector/pull/66)
- [Policy acceptance, issue #51](https://github.com/aydsman/ML-DDoS-Detector/issues/51)
- [S3 personal confirmations, issue #65](https://github.com/aydsman/ML-DDoS-Detector/issues/65)
- [W5 readiness record](reviews/owner-week5-readiness-2026-12-01.json)
- [Source/demo preparation record](reviews/owner-release-preparation-2026-12-01.json)
- [Eight-minute rehearsal preparation](demo-rehearsal.md)
