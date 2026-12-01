# Presentation outline and rehearsal checklist

Prepared November 26; updated December 1, 2026 after the course guideline.
Eight-minute rehearsal plan for one presenter, with other members ready for
questions/demo. Presenter selection and the actual Week 12 slot remain pending.
This is preparation, not a record of a completed team rehearsal or recording.
The report deadline is December 9; the earlier December 1 date is a team target.
The team authors the final report. These rehearsal prompts are internal aids.

## Before the demo

- Select and record the exact tested development commit. Match each report/figure to its evidence revision; current code and historical lab runs have different dates.
- If the existing dashboard preview is running, check its Data source and warning before presenting it. API data is not automatically live: an archived audit or replay is historical.
- For an empty local API plus the existing sample selector, run `.\.venv\Scripts\python.exe -m uvicorn ddos_detector.api:app --host 127.0.0.1 --port 8006` on Windows (use `./.venv/bin/python` on Linux) in the project Python 3.12 environment. Open `http://127.0.0.1:8006/frontend/`. This starts no capture, scoring or firewall activity. Select sample data for the fabricated-data tour; the empty API must remain visibly unavailable.
- To show an accepted archived monitor run, use the existing `./.venv/bin/python -m ddos_detector.api --audit-log PATH_TO_COMPLETE_RUN.jsonl --port 8006` procedure on Linux (use `.\.venv\Scripts\python.exe` on Windows) in [monitor.md](monitor.md). Use the actual retained complete audit file and keep its historical label. Do not overwrite a running preview's port.
- Check sidebar expansion, all four pages, graph inspection and a narrow layout. Test visible keyboard focus. For reduced motion, demonstrate correct final values without requiring animation.
- Prepare a fallback using the verified benign-service figure and source tables in [Ali's contribution](contributions/ali-evaluation.md). Identify screenshots/sample values as such; they are not a live demo or an active firewall result.

## Eight-minute rehearsal plan

Use Aadi's existing technical outline/deck as the source for the PPT. Direct
access to that saved deck remains unavailable through the owner's current
connection; Aadi must provide a shared export and the team must inspect the
actual PPT. Do not treat this Markdown outline as the required PowerPoint.

Plan 7:40 of content and keep 20 seconds for transition delays. The 90-second
demo fits inside the eight minutes. Q&A timing is not specified by the guideline;
confirm it rather than assuming extra presentation time.

| Time | Presenter prompt / screen | Evidence and stopping rule |
| --- | --- | --- |
| 0:00-0:25 | Introduce the networking problem and isolated-lab scope. | Describe aggregate SYN/UDP observation. Avoid a blanket server-safety claim. |
| 0:25-1:30 | Explain the capture, shared one-second windows, classifier and API/dashboard pipeline. | Separate aggregate scoring, source-rule attribution and actual firewall observations. |
| 1:30-2:15 | Show topology and feature groups. | Protected server .10, client .20, simulator .30; lab interface enp0s8. Twelve features describe aggregate IPv4 traffic; IP addresses are not model inputs. |
| 2:15-3:15 | Explain whole-session S1/S2 separation, RF/MLP/rate comparisons and leakage controls. | Scaler fits training only; thresholds stay fixed. Original S3 remains withheld pending #65 and reviewed release. |
| 3:15-4:15 | Show validation counts and local scoring cost. | RF/MLP each TN 300, TP 250, FP/FN 0 on S2. Rule TN 296, FP 4, TP 250, FN 0. Laptop medians 21.807/1.162 ms time prediction only. |
| 4:15-5:45 | Demonstrate A1 replay and all four dashboard views. | Pre-start the server using the merged runbook. Label synthetic and recorded/historical. At 5:45 return to slides even if navigation fails. |
| 5:45-6:35 | Explain the archived benign integration evidence. | 418 successful HTTP responses in 418 attempts, 173 scored windows/zero alerts across three runs. Configured 5 requests/s differs from achieved load. These are separate historical runs. |
| 6:35-7:20 | Explain limitations and the current acceptance boundary. | Original raw PCAP loss, narrow workloads and pending S3/live-policy/matched trials. Offline candidate counts and labelled simulation do not prove current protection. |
| 7:20-7:40 | Close with the working contribution and the next evidence needed. | Shared processing, inference and truthful dashboard work; complete the remaining reviewed experiments before stronger claims. |
| 7:40-8:00 | Buffer and hand back to the GA/TA. | Do not add a second demo or new unsupported results. |

### Demo fallback within the same time slot

- Prefer the portable A1 synthetic replay on the tested development revision.
  It needs no VM/firewall and does not use original S3. See
  [A1 at tested development 174698b](https://github.com/aydsman/ML-DDoS-Detector/blob/174698b87513525c9611c8dd7d05a6cb31359484/docs/w6-demo-runbook.md#a1-deterministic-replay).
- Show the mode/freshness label first, then Overview, one Traffic reading,
  Detections and Blocks. Empty blocks mean no records in that run.
- If the server or projector fails, use retained labelled screenshots from the
  same revision. Describe them as screenshots, never as a live result. A real
  backup recording is still required by the team's plan; none is claimed here.
- Keep live A2 or enforcement B out of the portable slot until the owners have
  retained and accepted their evidence. Adding them requires revising and
  timing the same eight-minute plan, not extending the talk silently.

## Questions to practise

- Why Random Forest as the primary classifier? The existing trusted/live-checked path works; S2 ties do not prove it beats the MLP. The owner retained RF 0.5 with the unchanged MLP/rate comparisons on December 1; the actual freeze/S3 release remains gated.
- What prevents leakage? Whole-session assignments, provenance excluded from features, training-only scaler fitting and unchanged thresholds; no final-test retuning.
- Why can a graph be flat or contain gaps? Real values may repeat; unrepresented intervals stay missing. The sample mode is explicitly fabricated.
- Is the server protected right now? Answer from current capture/firewall/policy evidence, not a green model-loaded indicator or old block history. Current default is monitor-only.
- What cannot be reproduced? Lost original raw PCAPs cannot be reconstructed from aggregate exports. Surviving hashes/feature exports and bounded packet samples support narrower checks.
- What is unfinished? Independent review of #54/#66, actual #50 settings approval, #51 Linux acceptance, approved S3 release/results, matched trials and final report/rehearsal/package acceptance. Vince's existing policy PCAPs and new attack-load monitor evidence have now been supplied and owner-recounted in #66; do not request those same bytes again. Narrow-source, clock and provenance limits still apply. Use [the owner handoff checklist](remaining-team-actions.md) for exact next actions.

## Actual rehearsal and final acceptance

- [ ] Select one presenter and rehearse the eight-minute plan against the same build and evidence records; other members practise Q&A/demo support.
- [ ] Ayden checks technical claims and answers the questions above aloud.
- [ ] Aadi checks the actual PPT and team-authored report against the received guideline and current measured-result sources.
- [ ] The team checks demo navigation, keyboard/touch behavior and fallback material.
- [ ] Record the actual rehearsal date, attendees, failures and follow-up actions.
- [ ] Recheck final candidate regression and record platform skips once the final code/evidence exists.
- [ ] Each member checks Brightspace team registration. Verify required source, team-authored report, actual PPT and submission details for December 9; cutoff time/upload packaging remain unconfirmed.

This outline does not mark Week 6 Done. Keep the group-sharing Word summary, private data, model files and raw timing samples off GitHub.
