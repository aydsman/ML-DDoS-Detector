# ML-DDoS-Detector: technical report draft

COMP-3670 team project. Consolidated November 30, 2026 by Ayden with Codex
assistance from the existing contributor sections. Contributors: Ayden, Aadi,
Mujtaba, Ali and Vince. Aadi remains the report editor.

**Review draft, not a final approved submission.** This draft describes the
implemented prototype and available measurements. The course rubric, final
format, citations, submitted code revision, final classifier evaluation,
integrated mitigation acceptance and presentation recording still require
completion or explicit limitation statements. The review basis is development
`fa01132`, with later proposed documentation/evidence identified by PR number.

## Abstract

The project implements a local network-observability prototype for detecting
aggregate SYN/UDP attack activity and preparing temporary source-scoped
mitigation in an isolated Linux lab. A shared packet-processing path extracts
twelve features from inbound IPv4 traffic in epoch-aligned one-second windows.
A saved Random Forest supplies aggregate predictions to a read-only API and
four-view dashboard. A scaled MLP and an aggregate rate rule provide offline
comparisons. A separate nftables adapter implements verified temporary blocks
and recovery bookkeeping; the automatic source-policy runner remains under
review and monitor-only by default.

Both learned models classified all 550 eligible S2 validation windows correctly
in the narrow controlled-lab split. These validation results are not final-test
accuracy or evidence of real-world generalization. Three archived benign runs
recorded 418 successful HTTP responses in 418 attempts and 173 scored windows
without alerts. Newly supplied policy-session exports passed bounded owner
reconciliation and score reproduction, but do not establish live mitigation
benefit. Original classifier S3, matched four-mode experiments and final live
acceptance remain pending. This report therefore distinguishes working
components and measured integration from the unfinished end-to-end evaluation.

## 1. Objective and scope

The intended end-to-end demonstration is normal traffic, an independently
recorded incident, aggregate detection, justified source attribution, a
firewall-confirmed temporary block and measured legitimate-client recovery.
An aggregate attack score alone does not identify which source should be
blocked. Source rules, protected addresses and actual enforcement observations
are separate parts of the design.

All live experiments belong to the isolated lab. The implemented scope is
inbound IPv4 TCP, UDP and ICMP addressed to the protected server. SYN/UDP are
the studied incident classes. The project does not establish general protection
against all DDoS traffic, distributed/spoofed sources or internet-scale attacks.

## 2. Architecture and implementation

### Background and design rationale

SYN and UDP incidents can alter arrival rates, protocol mix, flag counts and
packet-size statistics. This prototype combines these observations with source
diversity in fixed aggregate windows. A Random Forest provides the exercised
deployment path; a scaled MLP and a simple aggregate-rate rule provide explicit
comparisons. This design is evaluated only on the recorded scope below.
Library documentation explains scaling and estimator interfaces, but supplies
no evidence about this project's accuracy or mitigation benefit.

CIC-DDoS2019 is a candidate external reference dataset with raw captures and
flow features. Its flow records are not interchangeable with this project's
one-second aggregate feature vectors. The accepted results here use the team's
controlled-lab sessions. Public-data acceptance remains a separate open item.

```mermaid
flowchart LR
  P[Saved PCAP or Linux lab capture] --> F[Shared frame selection and normalization]
  F --> W[Epoch-aligned one-second windows]
  W --> M[Saved aggregate-window classifier]
  M --> A[Read-only API and four-view dashboard]
  W --> S[Separate per-source diagnostics]
  M --> Q[Source policy: draft, settings unapproved]
  S --> Q
  Q --> N[Scoped nftables lifecycle: live automatic acceptance pending]
```

![Architecture illustration Processing stages and the pending enforcement acceptance boundary](figures/aadi-architecture.png)

`pcap.py` reads saved captures, while `capture.py` supplies Linux AF_PACKET
frames. Parsing, normalization, aggregation and feature arithmetic are shared
between offline and live paths. Selection/skip reasons and bounded source
state prevent silent expansion of the input scope. Packet size is IPv4 Total
Length, including IP/transport headers and excluding link-layer headers.

Windows are start-inclusive/end-exclusive, aligned to Unix seconds, with a
one-second grace period. Missing observations are not fabricated as zero
traffic. Capped or incomplete windows retain their limitations and are not
treated as valid model inputs. See the [feature contract](feature-contract.md)
and [design](design.md) for exact definitions.

The twelve fixed feature names are `packet_rate`, `byte_rate`, `syn_count`,
`syn_ack_ratio`, `syn_no_ack_share`, `pkt_size_mean`, `pkt_size_std`,
`unique_src_ips`, `src_ip_entropy`, `tcp_share`, `udp_share` and `icmp_share`.
IPs, ports and timestamps are not model features. Per-source packet/SYN
diagnostics remain outside that model vector.

The dashboard provides Overview, Traffic, Detections and Blocks. It preserves
units, exact values, gaps, sample/replay provenance, stale data and connection
failure. Historical block records are not proof that a firewall rule remains
active. Its current monitor-only API does not yet consume automatic enforcement
state; that integration remains a separate handoff.

### Dashboard presentation and user workflow

Aadi's frontend separates data loading, response validation, status summaries,
navigation and graph inspection. The same four read-only API responses drive
all views. Refresh cycles do not overlap; failed or malformed candidates retain
the previous successful snapshot with a stale warning. Source changes clear
earlier records, preventing mock values from appearing under API provenance.
The backend headers distinguish synthetic, replay, recorded and live input.
The response assembly timestamp alone is not used as capture freshness.

Figure 1 shows the accepted mock dashboard layout. Its example rates and scores
are invented UI fixtures, not the results in Section 5. Figure 2 illustrates
the historical confirmed-block table; it does not show a currently enforced rule.
The available images predate this final report assembly and do not certify the
final release build or the missing W4 control integration.

![Figure 1 Mock dashboard layout from the Week 1 UI review](screenshots/dashboard-desktop.png)

![Figure 2 Mock confirmed block record from the Week 2 UI review](screenshots/week2-blocks.png)

The current setup/user guide is [setup-user-guide.md](setup-user-guide.md).
The exact backend support required for W4 is documented in
[aadi-backend-support.md](aadi-backend-support.md). Pending lifecycle/control
integration remains a limitation rather than a completed feature.

W4 follow-up [PR #68](https://github.com/aydsman/ML-DDoS-Detector/pull/68)
implements an opt-in lifecycle/control bridge and a labelled simulation. It is
not merged or accepted live-runtime evidence at this report checkpoint. Its
simulation is excluded from the measured results in Section 5.

## 3. Lab and reproducibility

The lab uses protected server `10.10.10.10`, legitimate client `10.10.10.20`
and controlled simulator `10.10.10.30` on the VirtualBox internal network.
`enp0s8` is the lab interface. `enp0s3` is management/NAT and is excluded from
capture/enforcement scope. Vince owns topology, capture and environment records;
Mujtaba owns workload and firewall components. Actual experiment environments
must retain their own revision and VM settings rather than combining facts
from different runs.

Python 3.12 is the project runtime. The trusted saved-model package requires
NumPy 2.5.4, scikit-learn 1.9.1, SciPy 1.18.1 and joblib 1.6.0. A fresh
unpinned install can be incompatible, so the restricted handoff requirements
must be installed into the same venv used by the monitor. See [lab setup](lab-setup.md),
[monitor operation](monitor.md) and setup correction
[#62](https://github.com/aydsman/ML-DDoS-Detector/pull/62).

Original raw lab captures were lost in the November 21 host reset. Reviewed
window exports, the split manifest, model packages and selected reconciliation
evidence survive. Their identities remain checkable, but full original capture
re-extraction cannot be claimed. New policy sessions use new identities and do
not replace original classifier S1/S2/S3. Raw data/models remain outside Git.

## 4. Data, models and leakage control

The accepted controlled-lab baseline uses whole-session S1 training, S2
validation and original S3 held-out assignments. Training has 553 eligible
windows; S2 has 550. Boundary/mixed/unknown and invalid/capped records follow
the reviewed exclusions. Whole sessions remain separate; preprocessing is
fitted only on training rows.

The Random Forest uses 100 trees, seed 3670, balanced class weights, one worker
and threshold 0.5. The comparison pipeline fits a StandardScaler and a
16-unit MLP on training data. Its declared validation threshold candidates
tie, selecting 0.5 under the fixed tie breakers. The aggregate rate comparison
uses strict `packet_rate > 42`, derived from the highest benign training rate.
That aggregate cutoff is not a source-blocking threshold.

The current recommendation is to retain the existing Random Forest integration
and report MLP/rate comparisons. This favors the exercised monitor/API path,
not greater accuracy or lower latency. Final pre-S3 selection and the approved
freeze remain unresolved. Team prior-attempt confirmation is tracked in
[#65](https://github.com/aydsman/ML-DDoS-Detector/issues/65).

CIC-DDoS2019 remains a separate unaccepted data source under
[#3](https://github.com/aydsman/ML-DDoS-Detector/issues/3). The controlled-lab
results must not be described as CIC-trained or as a completed public benchmark.

## 5. Results supported by the current evidence

### Evaluation method and interpretation

The classifier comparison uses session-separated S1 training and S2 validation
with reviewed eligible-window exclusions. Confusion matrices count aggregate
windows, not people, packets or source IPs. Precision is TP/(TP+FP), recall is
TP/(TP+FN), and F1 is 2TP/(2TP+FP+FN). The benign false-positive rate uses
FP/(TN+FP). These denominators explain the validation table and must remain
separate from client-request success fractions.

The service measurements below are three archived benign monitor-only runs.
Latency percentiles use successful completed HTTP attempts; achieved request
rate uses actual attempts over elapsed run time. Lag-skipped scheduled work is
not silently counted as a successful response. The runs differ in achieved
load, so they do not establish a matched defense comparison. A final four-mode
experiment would hold actual workload, reset conditions and instrumentation
comparable across no defense, monitor-only, rules and ML mitigation.

### 5.1 S2 validation

| Method | TN | FP | FN | TP | Validation F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Random Forest, 0.5 | 300 | 0 | 0 | 250 | 1.0000 |
| Scaled MLP, 0.5 | 300 | 0 | 0 | 250 | 1.0000 |
| Aggregate rate >42 packets/s | 296 | 4 | 0 | 250 | 0.9921 |

The rate rule's benign false-positive rate is 4/300, or 1.33%. The learned-model
tie on one selected validation session does not establish superior generalization.
Source: [model comparison](model-comparison.md).

### 5.2 Existing inference timing

| Method | Warm calls | Median | p95 |
| --- | ---: | ---: | ---: |
| Random Forest | 2,750 | 21.807 ms | 38.519 ms |
| Scaled MLP | 2,750 | 1.162 ms | 2.195 ms |

These November 21 i7-8650U Windows-laptop measurements time warm batch-size-one
prediction; they exclude capture, window accumulation, feature extraction,
validation/logging, API delivery and firewall work. Background load/power state
were uncontrolled. They are not VM or end-to-end latency. Source:
[benchmark record](reviews/inference-benchmark-2026-11-21.json).

### 5.3 Archived benign monitor/API integration

| Run | HTTP 200 / attempts | Successful-response p50 / p95 | Achieved requests/s |
| --- | ---: | --- | ---: |
| 01 | 205/205 | 2.17 / 3.65 ms | 2.53 |
| 02 | 113/113 | 2.27 / 4.18 ms | 1.59 |
| 03 | 100/100 | 2.28 / 3.85 ms | 2.00 |

All three configured 5 requests/s, but actual achieved workloads differed and
lag skips were recorded. Across them, 173 windows were scored without alerts.
The 418/418 fraction describes completed attempts, not all intended scheduled
work. These runs establish bounded benign integration; they are not a matched
attack/mitigation comparison. Source: [Ali's evaluation](contributions/ali-evaluation.md).

![Figure 3 Archived benign monitor only service response percentiles and achieved request rates](figures/ali-week5-benign-service.png)

Figure 3 is Ali's existing results figure, checked against
`reviews/ali-week5-benign-results.json` during assembly. It shows the requested
5 requests/s separately from achieved load and reports successful-response
latency in milliseconds. It contains no attack or automatic-mitigation trial.

### 5.4 New policy-session review

The owner independently reconciled the supplied November 28 export archive and
reproduced all 1,863 supplied model scores from its feature vectors. Calibration
A has 533 eligible benign/311 attack windows and 87 excluded windows; validation
B has 534 benign/318 attack and 80 excluded. All eligible windows agree with
their supplied binary labels at the fixed model threshold. Underlying packet
ground truth was not independently reconstructed from the four-file ZIP.

On December 1, the owner also checked the separate source handoff: 47 supplied
inventory files match their recorded hashes, all 12 attack CSVs reconcile with
run summaries, and both client CSVs contain 18,600 successful responses. The
supplied ten packet-reconciliation rows agree with exports/sender logs; raw
PCAP bytes were not supplied, so the independent packet recount remains pending.
A's after-clock check is 66.74 minutes after its last packet. The incomplete
incident journal and endpoint NTP/clock snapshots do not establish continuous
clock stability. The separate benign-only live log has 61 scored windows and
zero alerts, with processing delay min/median/max 1.008/1.009/1.228 s and scoring
2.4/2.6/5.6 ms. These measures have different boundaries; no attack-load age,
backlog or kernel-loss result is established. See the
[source review record](reviews/owner-policy-source-review-2026-12-01.json).

Two illustrative, unapproved source-policy settings each qualify all six
recorded incidents per session under the three-consecutive-window rule; the
unset baseline and a stricter sensitivity control qualify none. No protected
client qualifies. These are saved-window policy candidates, not actual block
requests or measured firewall outcomes. There is no benign UDP/ICMP or diverse
non-allowlisted client population supporting a general false-block claim.
See [the complete owner review](policy-evidence-owner-review.md).

### 5.5 Software regression

Ali's [November 30 checkpoint](reviews/ali-week6-regression-2026-11-30.json)
records 594 Python passes/seven optional skips and 39 frontend passes on macOS.
The owner reproduced 597 Python passes/four skips and all 39 frontend checks on
Windows while reviewing #64; dependency checks passed. Counts differ by optional
platform coverage. Skips are unavailable coverage, not Linux lab acceptance.

## 6. Mitigation and experiment status

The manual adapter owns a dedicated nftables table and verifies scoped install,
removal and expiry observations. A persistent journal retains reservations and
original deadlines through recovery; uncertain outcomes remain unresolved.
A crash can leave rules present until the recovery process runs. This is not
kernel-side autonomous expiry. The draft automatic runner is
[#47](https://github.com/aydsman/ML-DDoS-Detector/pull/47).

The planned comparison is no defense, monitor-only, rule-based mitigation and
ML mitigation under matched actual workloads, reset conditions and instrumentation.
Those matched trials are not complete. Source settings, maximum window age,
independent Linux lifecycle acceptance and confirmed-event dashboard integration
remain gated by [#49](https://github.com/aydsman/ML-DDoS-Detector/issues/49),
[#50](https://github.com/aydsman/ML-DDoS-Detector/issues/50) and
[#51](https://github.com/aydsman/ML-DDoS-Detector/issues/51).

| Required final outcome | Current status |
| --- | --- |
| Original S3 RF/MLP/rate results | Withheld pending #65 and approved freeze |
| Live false blocks, install delay, expiry and recovery | Final integrated acceptance pending |
| Matched four-mode service improvement | Not measured |
| VM CPU/RSS and capture coverage under relevant trials | Incomplete |
| Final Linux start/stop runbook at current #41 head | Independent retest pending |
| Full team rehearsal and backup recording | Pending |

## 7. Discussion and conclusion

The working contribution is a shared, tested extraction/inference/API/dashboard
pipeline, saved-model comparisons, auditable workload records and scoped manual
firewall lifecycle. Its evidence supports narrow validation and benign
integration conclusions. It does not yet support a claim of complete automatic
DDoS protection or measured availability improvement.

Major limitations are one lab topology, correlated selected windows, narrow
source/workload diversity, incomplete public-data acceptance, lost original raw
captures, unobserved end-to-end loss/resource quantities and unfinished final
evaluation. Report disappointing or unavailable outcomes explicitly. Do not
choose a new classifier or thresholds after viewing held-out results.

## References, attribution and final editing

### Contribution attribution

Ayden supplies architecture and ML methodology; Vince supplies infrastructure
and shared packet processing; Mujtaba supplies workloads and the firewall
lifecycle; Ali supplies experimental method and evidence review; Aadi supplies
the dashboard and assembled narrative, figures and presentation outline.
The [W5 source map](w5-assembly-checklist.md) identifies the collected documents
and remaining owner reviews. Each component author must confirm attribution.

### Appendix and reproducibility index

- [Setup and user guide](setup-user-guide.md): operating modes and troubleshooting.
- [Feature contract](feature-contract.md): exact ordered vector and units.
- [Measurement formats](measurement-formats.md): run identities and metric definitions.
- [Demo runbook](w6-demo-runbook.md): synthetic A1 versus gated live A2/B.
- [Final handoff checklist](final-handoff-checklist.md): release and submission gates.
- [Aadi's contribution](contributions/aadi-dashboard-report.md): frontend semantics and editorial scope.

The review package uses numbered references for navigation pending confirmation
of the course's required citation style. Project measurements below are linked
to their original records and are not independently remeasured by this edit.

1. ML-DDoS-Detector team, feature and API contracts, project repository, 2026:
   [feature contract](feature-contract.md), [API contract](api-contract.md).
2. Ayden, controlled-lab model comparison, 2026: [model comparison](model-comparison.md).
3. Ali, evaluation contribution and archived benign results, 2026:
   [evaluation](contributions/ali-evaluation.md), [data](reviews/ali-week5-benign-results.json).
4. Ayden, bounded policy evidence review and December 1 follow-up, 2026:
   [review](policy-evidence-owner-review.md). These records support only the stated bounds.
5. Scikit-learn developers, StandardScaler documentation, accessed December 1, 2026:
   https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.StandardScaler.html .
   Background on feature scaling; no project timing or accuracy is inferred from library documentation.
6. I. Sharafaldin, A. H. Lashkari, S. Hakak and A. A. Ghorbani,
   Developing Realistic Distributed Denial of Service DDoS Attack Dataset and Taxonomy,
   IEEE ICCST, 2019; official dataset page:
   https://www.unb.ca/cic/datasets/ddos-2019.html . Background and candidate-data context only;
   this project's accepted baseline is controlled-lab data, not a completed CIC benchmark.

Editorial status December 1: Aadi's AI-assisted assembly adds the dashboard
narrative, labelled figures, references, setup/user guide and presentation draft.
Actual course-format acceptance, contributor approvals and final sign-off remain
pending. Experimental status in this draft is deliberately unchanged.

Primary project evidence: [design](design.md), [feature contract](feature-contract.md),
[API contract](api-contract.md), [baseline](week2-pilot-baseline.md),
[evaluation protocol](week5-evaluation-plan.md),
[Vince's infrastructure contribution](contributions/vince-infrastructure.md),
[Ayden's ML contribution](contributions/ayden-ml-methodology.md),
[Mujtaba's traffic/firewall contribution](contributions/mujtaba-traffic-mitigation.md),
and [Ali's evaluation contribution](contributions/ali-evaluation.md).

Aadi must align this assembled draft with the actual course rubric and reference
style and obtain team review. The dashboard narrative and labelled screenshots
are present; subsequent source corrections require refreshed exports. Confirm
any additional literature citations required by the rubric. Replace pending
result rows only with reviewed evidence. Keep
the group-sharing Word summary off GitHub. This draft is not a submission receipt
or approval to promote development to main.
