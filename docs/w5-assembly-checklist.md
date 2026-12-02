# W5 report assembly and review

December 1, 2026. W5 delivers a complete review draft and presentation outline with remaining corrections identified. It does not require inventing unfinished evaluation results. The November 25 planning deadline has passed; this record states the actual assembly date.

Course-guideline update, December 1: the generated assembly below is internal
reference material, not an acceptable final report. The supplied guideline
prohibits AI-generated reports. Team-authored prose, 10-25 pages at 14 points,
single spacing and one column, plus a PPT/eight-minute presentation, are now
known requirements. See [the course review](aadi-review-package.md#course-guideline-received-december-1).

## Contribution and evidence map

| Contributor | Collected source | Assembled report coverage |
| --- | --- | --- |
| Ayden | [Architecture and ML](contributions/ayden-ml-methodology.md), [model comparison](model-comparison.md), PR #66 evidence review | Abstract, architecture, data/models, S2, timing, policy evidence and limits |
| Vince | [Infrastructure](contributions/vince-infrastructure.md) | Capture/window design, VM topology, rebuild and original-PCAP loss, environment limits |
| Mujtaba | [Traffic and mitigation](contributions/mujtaba-traffic-mitigation.md) | Workload accounting, scoped manual lifecycle, runtime/expiry limitations |
| Ali | [Evaluation](contributions/ali-evaluation.md), [benign results JSON](reviews/ali-week5-benign-results.json), [figure](figures/ali-week5-benign-service.png) | Experimental method, denominators, service table/figure, pending comparisons |
| Aadi | [Dashboard and assembly](contributions/aadi-dashboard-report.md) | Dashboard workflow, labelled screenshots, references, outline and missing-evidence tracking |

## Draft contents

- [Complete report draft](project-report-draft.md): abstract, scope/background, architecture, lab, data/model method, evaluation method, available results, mitigation status, discussion/conclusion, references and appendices.
- Architecture: editable Mermaid plus local PNG illustration; pending source-policy/live acceptance is explicitly labelled.
- Figures 1 and 2: historical mock UI screenshots; no experimental values inferred.
- Figure 3: Ali's archived benign service figure; requested and achieved rates remain distinct.
- Tables: S2 confusion counts/F1, laptop inference timing, actual benign HTTP attempts/latency/rates, final-outcome status.
- [Presentation outline](aadi-review-package.md#presentation-sequence): ten sections; saved deck is linked in that handoff. The course requires one eight-minute presenter; use the existing timed rehearsal plan and verify the actual PPT/export and delivery.
- [Setup/user guide](setup-user-guide.md) and contributor attribution are available for review.

## Missing evidence and corrections

| Item | Owner / prerequisite | Treatment in draft |
| --- | --- | --- |
| Course authorship/format and remaining upload details | Team authors; Aadi checks received guideline | Internal generated notes only; team writes the submission, checks 10-25 pages/14 points/single spacing/one column and confirms unstated details |
| Original held-out S3 results | Team freeze/prior-attempt confirmation #65; approved operator | Withheld, never replaced by S2 or new policy sessions |
| Source policy approval and Linux lifecycle acceptance | Ayden #50; Vince/Mujtaba #49/#51 | Candidate-window evidence only; no live effectiveness claim |
| Matched four-mode service results | Ali with workload/runtime owners | Explicitly not measured; no improvement percentage |
| Capture provenance/runtime age under attack load | Owner recount in #66; Ali independent review needs private access | Original policy and attack-load monitor files are supplied and owner-recounted; retain clock, drops/backlog and post-run revision limits |
| W4 current-state/control integration | PR #68 owner wiring and Linux checks | Simulation and pending runtime acceptance identified |
| Final build numerical audit and approvals | Ali plus all contributors after revision freeze | Checkpoint only, no final sign-off |
| Rehearsal, recording, final Word layout and submission | W6 owner reviews and actual rubric | Separate finalization gates, not claimed by W5 assembly |

## W5 acceptance status

Assembly checks: 58 local links/figure paths resolve across the report, contribution, checklist and package index. HTTP totals (418 attempts/418 successes), scored windows (173), zero alerts, all per-run rounded table entries and rate-rule F1/FPR arithmetic match the committed source records. Ali's figure was visually inspected. This is a transcription/assembly check, not a new raw-data reproduction or final numerical sign-off.

The requested review draft, member-source map, available results figure/tables, references and presentation outline are assembled. PR #67 is the review location and depends on PR #66. Team acceptance is pending. W5 remains Review/testing until reviewed; this document does not mark the task Done or backdate its completion.
