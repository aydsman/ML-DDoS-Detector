# Owner review of the November 28 policy exports

Reviewed November 30, 2026 by Ayden through Codex. This is an AI-assisted,
bounded offline review for issues [#49](https://github.com/aydsman/ML-DDoS-Detector/issues/49)
and [#50](https://github.com/aydsman/ML-DDoS-Detector/issues/50), not approval to
enable automatic mitigation. The [machine-readable review](reviews/owner-policy-export-review-2026-11-30.json)
retains the artifact identities, candidates, every incident outcome and limitations.

Latest evidence update: the [Drive follow-up below](#drive-raw-capture-and-attack-load-follow-up-december-1) independently recounts both raw PCAPs and the new attack-load runtime. Earlier missing-file statements describe their historical handoffs.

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

## Source handoff follow-up, December 1

The [source archive supplied on #49](https://github.com/aydsman/ML-DDoS-Detector/issues/49#issuecomment-7300887286)
was checked against SHA-256
`afde7fe87fb8bde12a80f6974dfa0529fe2e9d3902e1384ed4770d09f529c185`.
The [separate machine-readable source review](reviews/owner-policy-source-review-2026-12-01.json)
updates the November 30 export-only scope; it does not rewrite that historical record.

- Across the two archives, 47 of the original 50 inventory entries were present
  and their hashes matched. Both raw PCAPs and B's large stdout duplicate were
  absent. Hashes of absent files are reported identities, not verified bytes.
- All 12 attack CSVs reconcile with their run summaries and export identities:
  A has 57,589 sent rows and 11 skipped schedule slots; B has 57,590 and 10.
  Indices retain the skipped slots. Both client CSVs independently contain
  18,600 successful 2xx responses and no recorded skips. This is narrow workload
  verification, not evidence of service improvement under mitigation.
- Both schedules and the source clock files match the export. A's endpoint
  drift is +28.469/+16.387/+35.223 ms for server/client/attacker; B's is
  -0.074/+0.560/+0.087 ms. A's server after-clock sample is 4,004.151 s
  (66.74 minutes) after the last captured packet; B's is 115.597 s after.
  All four NTP snapshots report chrony inactive and `NTP=no` on all three VMs.
  These are endpoint observations, not continuous clock monitoring.
- The incident narrative and journal were inspected. The journal also reports
  corruption/replacement and a kernel-message buffer overrun, so it cannot
  independently rule out missing events or clock excursions. The supplied
  narrative places the console lockup after capture; that ordering is not
  newly established by independent event instrumentation.
- All ten reconciliation rows match supplied export source/protocol counts and
  the provided sender CSV counts in the same uncorrected epoch second. The
  supplied tshark script was read, not executed; its outer-header destination
  check avoids counting quoted inner ICMP headers. Without the raw PCAPs,
  the tshark column remains Vince's reported packet recount. HTTP requests
  are not TCP packets, and same-second matching is not offset-corrected matching.
- The separate live benign audit log independently contains 61 scored windows,
  zero attack predictions and terminal `completed`. Processing delay is
  min/median/max 1.008/1.009/1.228 s; scoring time is 2.4/2.6/5.6 ms.
  The former includes the one-second window-close grace and is not inference
  latency. Kernel drops and backlog remain null, not zero. There is no
  attack-load live runtime log in this handoff.

## Decision and exact remaining handoff

Keep committed settings null, scope verification false and startup monitor-only.
The exports support further bounded analysis, but do not complete #49/#50:

1. The supplied schedules, workload CSVs, clock/NTP files and incident files
   have now been checked as above. For an independent packet recount, Vince
   still needs to provide the two existing raw PCAPs privately (or a separately
   agreed traceable packet subset); preserve the verified source archive and
   raw-data backups outside Git. B's omitted stdout duplicates the client
   summary/CSV and is not required to reconcile those supplied records.
2. Retain A's delayed after-clock check and incomplete incident journal as
   limitations. Do not change endpoint agreement into proof that no clock step
   or excursion occurred; request a new session if independent review finds
   this assumption unacceptable for the intended claim.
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


## Drive raw-capture and attack-load follow-up, December 1

This follow-up supersedes the earlier missing-PCAP and missing-attack-runtime
handoff items, while preserving the historical reviews above. Ayden supplied
Vince's shared `lab-sessions` folder; the original downloads remain outside Git.
The [bounded raw/runtime review](reviews/owner-drive-evidence-review-2026-12-01.json)
records archive/file identities, counts, methods and remaining acceptance gates.
This is an AI-assisted owner review, not independent peer approval or submission
prose. No downloaded script was executed, no model was fitted, and original
classifier S3 was not opened. Only the previously trusted, hash-verified forest
and metadata were loaded.

### Original sessions now independently recounted

All 50 files in the November 28 inventory are supplied and match, including
both raw PCAPs and B's duplicate client stdout. Using the shared inbound frame
normalization, the owner recreated every feature and source/protocol/known-flag
count in all 1,863 exported windows from the actual packet bytes, then reproduced
every original-model score and decision. Independent outer transport-header
checks matched all twelve run-level SYN-only/UDP sender counts, without counting
quoted ICMP inner headers. This extends, rather than substitutes for, the
previous CSV/identity/clock checks. Label timing still relies on the documented
endpoint-offset/no-unobserved-excursion assumption.

| New session | Raw PCAP frames | Selected inbound packets | Recreated windows/scores |
| --- | ---: | ---: | ---: |
| Calibration A | 171,354 | 123,632 | 931 |
| Validation B | 171,347 | 123,635 | 932 |

**Timestamp wording correction:** the export manifest's first/last packet times
refer to selected inbound packets, not all frames in the raw capture. A's raw
capture ends 89.348 seconds after its last selected packet. The earlier
4,004.151-second after-clock interval is measured from the last selected packet.
It must not be described as an interval from the last raw frame. The delayed
clock check and incomplete incident journal remain limitations.

### New monitor-only workload and runtime evidence

All 35 runtime inventory entries match for `policy-runtime-2026-12-01-a`.
The 157,520-frame PCAP contains 114,424 selected inbound packets. The owner
recreated the packet counts, features and forest predictions for all 701 live
scored windows; the log terminates `completed`, with no late drops, discarded
partial windows or gaps. Its 364 attack predictions are observed model outcomes,
not a new accuracy result or original classifier S3 evaluation.

All six offered runs remain at the recorded 160 packets/s setting: the raw
outer-header recount agrees with all 57,589 successfully sent SYN/UDP packets;
11 skipped schedule slots are retained. The client CSV contains 14,000 successful
2xx responses in 14,000 attempts at about 20 requests/s. These are monitor-only
workload results, not measured mitigation benefit or a matched four-mode trial.

| Measured quantity | Median | p95 | Maximum |
| --- | ---: | ---: | ---: |
| Window end to scoring start, including 1 s close grace | 1.007 s | 1.042 s | 1.051 s |
| Scoring duration only | 2.5 ms | 2.8 ms | 9.0 ms |
| Monitor CPU, percent of one core (includes startup) | 0.991% | 2.972% | 66.388% |
| Monitor RSS, Linux reported kB | 157,140 | 157,228 | 157,228 |

The CPU/RSS totals reproduce all 754 retained samples / 753 CPU intervals.
The reported p95/p99 use the lower observed order statistic; interpolation
would give slightly different CPU tails. The approximate window-end-to-score-end
maximum from logged time plus rounded scoring duration is 1.0538 s. It excludes
log flushing, policy execution and firewall work, so it is not exact control or
block-install latency. The observations support a bounded lab age discussion,
not a guaranteed future maximum or numerical policy approval.

Monitor-socket kernel drops are zero, tcpdump separately reports zero drops,
and the retained interface RX-drop delta is zero. These scopes are not added
together and do not establish total-path losslessness. Backlog remains null.
Clock endpoint drift is server +5.228 ms, client +10.479 ms and attacker +7.498 ms;
endpoints cannot exclude an intra-run clock excursion.

The provided server script invokes the monitor directly; it does not test
`monitor-start.sh` / `monitor-stop.sh`. The run log's revision field is blank;
`revisions.txt` records clean monitor revision `9e8bf1d` after the run. The
resource sampler records a PID but no process start identity. Preserve these
provenance limits; do not infer full #41 start/stop or #51 lifecycle acceptance.

### Remaining acceptance after this download

The prior requests to supply the existing PCAP bytes and a real attack-load
monitor log have been satisfied at owner-recount level. Do not request those
same missing files again. Ali still needs to independently review current #54
clock/exporter hardening and these numerical findings. #50 still needs an
explicit supported lab settings/age decision, including narrow-source and clock
limits; no committed null/defaults are changed here. #51 still needs verified
current scope/allowlist, actual policy requests and duplicate/cap behavior,
install/expiry, failure, cleanup, recovery and protected-client/management checks.
The #68 simulation and unaccepted owner wiring do not supply that evidence.

## Concrete settings proposal and actual-code check — December 1

[policy-settings-proposal.json](policy-settings-proposal.json) makes the existing
Gap B candidate concrete for independent review: TCP >300 packets/s **or**
TCP SYN-only >150/s; UDP >150 packets/s; source/protocol share >=0.5; three
consecutive complete, eligible attack-predicted windows. ICMP remains disabled.
The proposed maximum age is 2 seconds; retain 300-second non-renewing blocks and
20 reservations. The rate and SYN gates are OR, not AND. The 42 packets/s
aggregate comparison classifier is a separate method, not a source threshold.

The settings are a narrow-lab proposal, not approved automatic defaults. A
2-second age budget exceeds the observed attack-load timing and prior benign
maximum but is not a guaranteed future bound. Controller time includes work
excluded from the recorded scoring timings. Future/over-age windows must be
rejected with streak resets; overload does not justify silently raising the
budget. No backlog bound, broad legitimate-source performance or actual block
latency is established.

[The reproducible check](../tools/reviews/check_policy_proposal.py) ran against
the actual #47 policy code at `89cb7f4534e35f2e5a9d4d1011297f1e4f95e899` and the
hash-verified original A/B exports, whose raw-byte reconciliation is above. It
preserves all chronological rows and resets excluded-window streaks. It
reproduces **278/294 eligible source windows**, covering **6/6 recorded incidents
in each session**, with only simulator `10.10.10.30` qualifying. There are no
protected-source or non-attack-labelled eligibilities in these narrow sessions.
These are candidate windows, not independent incidents, requests or confirmed
blocks; the protected client alone cannot estimate general false-block rates.
All previously considered alternatives remain in the November 30 record.

An in-memory transport exercise verifies the proposed 2-second gate rejects
stale/future windows, resets streaks, installs once on the third subsequent valid
window, suppresses repeat renewal and releases the reservation after confirmed
300-second expiry. It creates zero real rules. The proposal wrapper is rejected
by the runtime parser, and its unapproved settings/scope cannot enable automatic
mode. Results: [bounded check](reviews/owner-policy-proposal-check-2026-12-01.json).

To reproduce, use the compatible Python 3.12 environment, put the exact #47
checkout on `PYTHONPATH`, and invoke this branch's
`tools/reviews/check_policy_proposal.py --sessions <private-original-sessions>
--proposal docs/policy-settings-proposal.json --output <new-local-result.json>`.
The sessions path contains both November 28 session directories. Do not run the
downloaded shell scripts. This command neither loads a model nor accesses S3 or
a real firewall. Separate existing enforcement/runner regressions at the same
#47 head passed **47 checks** on December 1; live Linux acceptance is separate.

Ali must review current #54 clock hardening and this proposal/evidence before
an actual settings approval reference is recorded. Vince/Mujtaba then perform
#51's real scoped acceptance with accepted single-owner integration. Committed
runtime defaults remain null and startup remains monitor-only.
