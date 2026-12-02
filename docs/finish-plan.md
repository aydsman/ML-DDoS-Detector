# Team finish plan — December 1, 2026

**Owner-approved completion criteria. Track progress in [issue #74](https://github.com/aydsman/ML-DDoS-Detector/issues/74).**

## What changes now
Finish the agreed working project, then tidy it. This plan and issue #74 supersede older process instructions that demand separate preliminary reviews or extra experiments. Existing evidence, known limitations and actual course requirements remain valid.

- **One final integration PR: #68**, branch `codex/aadi-w4-mitigation` → `development`. Mujtaba coordinates backend integration; Aadi owns the UI connection; Vince supplies the Linux run.
- Reuse needed changes from #47/#41 and the essential setup/CI fixes from #72. Their separate reviews are not prerequisites. Preserve source branches and evidence until the final integration is accepted.
- **One final acceptance round**, coordinated by Ali, using one consolidated QA report. Fix concrete failures in the same PR; rerun only affected checks. No separate approval per weekly card. Honor any enforced repository/course requirement.
- #73 cosmetic cleanup is deferred. Documentation rearrangement, identity-map polish, new UI features and new CIC collection/experiments are not completion blockers.
- Do not mark missing evidence as passed, alter model/S3 history, or present simulation as live. One existing result may satisfy several cards.

## Final packages — no new prerequisite reviews

| Owner | Deliverable | Done when |
| --- | --- | --- |
| Ayden @aydsman | Record supported narrow-lab policy settings/limits; freeze the existing RF/MLP/rule comparison; execute once after #65 history decision; coordinate final build. | Actual settings decision and preserved results/package identities exist. Owner evidence can support the lab decision; independent numerical checking joins final QA. |
| Mujtaba @MujAns | Compose policy → firewall → API in #68; reuse #47/#41 and essential #72 fixes; keep one runtime owner and correct locking/idle expiry/cleanup. | Automatic records reach the dashboard truthfully and the acceptance cases below pass. Your #65 personal response is received; do not repeat it. |
| Vince @iamnobody0101 | Run that build in the isolated Linux lab and preserve one evidence folder. | Same revision/config/model, startup/stop/counters, bounded normal/SYN/UDP runs, client access and lifecycle outcomes are recorded. Existing raw captures/runtime are already supplied; do not recreate them for delivery. |
| Ali @alikabbanii | Give private Google account for reviewer access; clarify personal S3 history; produce **one** final QA/results report. | Inspect the shared raw evidence, the integrated session and frozen comparison; return pass/fail plus one concrete defect list. No separate preliminary sign-offs. |
| Aadi @aadibh78 | Complete dashboard connection in #68; personally answer #65; supply actual PPT and coordinate team-authored report. | All existing four views/data-state warnings work; actual accessible PPT/report/source package meets the supplied course requirements. Generated report prose stays internal reference. |

## Fixed completion checklist

### W4: integrated working system
- [ ] Ayden records actual model/config/settings identity and supported lab-only limits. Existing proposal is not approval; defaults stay monitor-only until an explicit scoped decision.
- [ ] #68 connects automatic events truthfully through one runtime/adapter and shared state/control lock. Do not falsify `monitor_only` to bypass DashboardStore validation.
- [ ] One Linux acceptance session covers: start/stop + capture health; normal client; bounded SYN and UDP detection/block confirmation; duplicate/no-renewal + cap; expiry while idle; removal/permission failure; interruption/recovery/cleanup; protected client and management reachability. Reuse already valid evidence for unchanged cases.
- [ ] Existing Overview/Traffic/Detections/Blocks and controls show actual state, including stale/unavailable/error and requested versus confirmed actions. Ali records this in the single QA report.
**Then W4 cards can close for their satisfied criteria. No extra review tier.**

### W5: fixed evaluation, can progress alongside W4
- [ ] Resolve #65's two remaining personal clarifications (Aadi, Ali). Ayden and Mujtaba are recorded; preserve Vince's qualified recollection. Silence is not a clean-history confirmation; Ayden records an honest history decision if uncertainty remains.
- [ ] Freeze unchanged RF 0.5 primary, saved MLP 0.5 and strict aggregate >42 packets/s comparison; retain eight artifact hashes, actual execution revision/operator and a fresh output directory.
- [ ] Run the original S3 comparison once, retain all outcomes/exclusions/attempts; no S3-based tuning. Ali checks those same results in final QA.
- [ ] Each member supplies their own report contribution using supported results and limitations. Do not invent repeated mitigation-benefit experiments.
**W5 classifier evaluation does not wait for #49/#50/#51 or UI polish.**

### W6: deliver and present
- [ ] One actual final build/package check and Ali's consolidated QA report; fix demonstrable blockers in #68.
- [ ] Human-authored report, accessible actual PPT, source and startup/demo instructions ready. Supplied guideline: report due Dec 9; 10–25 pages, 14-point, single-spaced, one column; introduction/design/implementation/performance. Confirm actual Brightspace upload/cutoff and each member's team registration.
- [ ] Select one presenter, hold one eight-minute timed rehearsal/Q&A, retain a usable backup demo recording, then preserve actual submission receipt.
**Screenshots/preparation are not a rehearsal or submission.**

## How to report a blocker
Reply here with **failed checklist item → observed error/evidence → who can fix it → next concrete action**. Keep pass results. Reopen only for a reproducible failure of this checklist, incorrect results/misleading claims, or an actual course requirement. New improvement ideas go under “After completion”; Ayden must explicitly approve any scope change.

No acknowledgement PR or new review issue is required. Start your package; link the finished artifact here. Existing Trello cards point to the same packages; preserve completed work and credit shared evidence across cards.

## Existing work and closure map

| Record | Use now | Close/update when |
| --- | --- | --- |
| #5 | Umbrella index; no second checklist | Link accepted #74 outcomes; keep historical evidence scoped. |
| #49 / #66 | Received policy/runtime evidence and proposed settings | Fold Ali's numerical/raw check into final QA. Do not request already supplied archives again or gate integration on another preliminary approval. |
| #50 | Ayden's explicit supported settings decision | Record actual scoped decision/config/hash/limits. Final QA checks the basis; no separate advance peer sign-off is required. |
| #51 | Vince/Mujtaba's combined real Linux evidence | The fixed W4 cases pass or a concrete failed case remains open. |
| #41 / #47 | Input code and retained historical reviews | Coordinator incorporates needed changes into #68; then close as superseded, without claiming that closure is a merge or Linux pass. |
| #68 | Sole remaining functional integration PR | One final QA report plus passing applicable checks; merge development, then promote the accepted build to main without another optional review tier. |
| #65 | Personal S3 history decision | Record remaining Aadi/Ali responses or explicit owner treatment of uncertainty, then actual freeze and one evaluation. No inference from silence. |
| #67 | Assembly workspace and actual deliverable links | Team-written report, actual PPT and course/package requirements are satisfied; reuse verified guides without another review cycle. |
| #72 | Essential setup/CI input | Bring verified necessary fixes into #68; no old-version downgrades or unrelated polish required for completion. |
| #73 / #3 | Deferred cleanup / further CIC experiment | Non-blocking for the controlled-lab release. Preserve findings; do not claim CIC-trained results. |

Use the existing private evidence handoff for raw/model access. Do not publish private files or Google account addresses. The snapshot tests at 8916464 remain checkpoint evidence; run the applicable suite on the actual combined code once, then repeat only when code changes or a test fails. A docs-only update does not require new model/lab experiments.

