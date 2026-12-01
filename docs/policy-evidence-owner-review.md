# Owner review of the November 28 policy exports

Reviewed November 30, 2026 by Ayden through Codex. This is an AI-assisted,
bounded offline review for issues [#49](https://github.com/aydsman/ML-DDoS-Detector/issues/49)
and [#50](https://github.com/aydsman/ML-DDoS-Detector/issues/50), not approval to
enable automatic mitigation. The [machine-readable review](reviews/owner-policy-export-review-2026-11-30.json)
retains the artifact identities, candidates, every incident outcome and limitations.

## Inputs and independent checks

Vince's four-file export ZIP matches posted SHA-256
`b737a7d9da53196a8a5a7987215c773da86c4dc8a6d7c328110c758ff1be25c0`.
Each manifest and window-file hash matches its recorded identity. Both session
UUIDs are distinct, and the original model identity and 0.5 threshold are unchanged.
The exporter revision is `eb90aae`; current `c014e4f` differs only in runbook text.
All 44 focused exporter/timing tests pass at that current head.

The owner checked every chronological window, not a class-balanced subset:
unique window IDs, consecutive epoch seconds, session/role identity, selected
packet totals, source/protocol sums, known/unknown TCP-flag accounting, packet
label totals, packet-rate/SYN/protocol-share and byte-rate/mean-size identities.
The manifest's finite clock samples bracket capture, and the reported sent,
CSV-row and matched-capture attack counts reconcile. These checks do not
independently recreate the underlying packets or workload CSVs.

Only the existing trusted model package was deserialized after verifying its
model and metadata hashes. All 1,863 supplied scores and decisions were
reproduced from their supplied feature vectors, using the recorded Python/ML
runtime. No model was fitted or retuned, and original classifier S3 was not read.

| New policy session | Complete windows | Eligible benign | Eligible attack | Excluded | Scores reproduced |
| --- | ---: | ---: | ---: | ---: | ---: |
| Calibration A | 931 | 533 | 311 | 87 | 931 |
| Validation B | 932 | 534 | 318 | 80 | 932 |

All eligible attack windows had aggregate attack predictions, and all eligible
benign windows had benign predictions. This is one narrow lab workload per
session with correlated windows, not classifier S3 accuracy or a broad benchmark.

## Policy sensitivity, not a release configuration

The existing `SourcePolicy` implementation at draft #47 revision `89cb7f4`
processed each complete sequence, including excluded windows that reset streaks.
The source-protection check was retained. No automatic `Enforcement`, firewall
adapter, journal, block request or actual rule was used.

Calibration A's eligible legitimate TCP counts range from 40–43 packets/s and
0–1 SYN-only/s. Its attacker TCP counts range from 316–322 packets/s and
158–161 SYN-only/s; UDP counts are 160–161 packets/s. These describe this
particular client and offered load, not legitimate-traffic ceilings.

| Offline illustration | TCP / UDP packet threshold | SYN threshold | Minimum share | A incidents qualified | B incidents qualified |
| --- | --- | ---: | ---: | ---: | ---: |
| Committed unset baseline | null / null | null | null | 0/6 | 0/6 |
| Gap A | 200 / 100 | 100 | 0.1 | 6/6 | 6/6 |
| Gap B | 300 / 150 | 150 | 0.5 | 6/6 | 6/6 |
| Strict sensitivity control | 400 / 200 | 200 | 0.9 | 0/6 | 0/6 |

ICMP stays unset in every illustration. Rates use the existing strict greater-than
comparison, share uses greater-than-or-equal, and three consecutive windows are
required. All illustrations and the failing control are retained; none was
promoted to an approved numerical setting.

Gap A and Gap B each produce 278 eligible source/windows in A and 294 in B.
They produce no non-attacker or protected-client eligibility in these exports.
That does not establish a general false-block rate: the only legitimate source
is protected, the aggregate model already rejects its benign windows, and no
benign UDP/ICMP or diverse legitimate-source population is present.

First eligibility at a saved window's end is 5.522–6.462 seconds after the
reported incident onset in A and 5.573–6.296 seconds in B. These hypothetical
window-end eligibility delays exclude real model processing, queueing,
request/install latency and clock uncertainty. They are not live detection or
block-delay measurements.

## Decision and exact remaining handoff

Keep committed settings null, scope verification false and startup monitor-only.
The exports support further bounded analysis, but do not complete #49/#50:

1. Vince supplies inspectable provenance matching the posted hashes: schedule,
   before/after clock files, NTP state, sender/client run summaries and bounded
   traceable CSV/packet samples, plus the session A incident journal. Raw files
   stay private; preserve the two verified copies.
2. Explain the approximately 65-minute delay before A's after-clock check and
   retain evidence relevant to any clock step or excursion. Endpoint agreement
   alone cannot establish intra-session clock behavior.
3. Supply real processing/queue/scoring age and clock evidence for the unchanged
   model in the relevant workload. Offline export timing and a benign-only
   startup check cannot justify the policy's maximum window age.
4. Independently review the current exporter clock-hardening changes and this
   bounded policy review. Resolve source-policy specificity and actual
   duplicate/cap behavior before claiming a complete combined-policy result.
5. After a supported settings decision, Vince/Mujtaba perform fresh Linux
   scope/allowlist, install, expiry, failure, cleanup and recovery acceptance in
   [#51](https://github.com/aydsman/ML-DDoS-Detector/issues/51). Then integrate
   confirmed events into the dashboard; candidate source/windows are not blocks.

The new sessions remain separate from original classifier S1/S2/S3. These checks
do not recover lost original raw captures, approve CIC data, complete four-mode
service experiments or authorize a held-out evaluation.
