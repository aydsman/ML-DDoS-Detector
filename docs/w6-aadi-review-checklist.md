# Aadi W6 review checklist

Prepared December 1, 2026. Review package, not final submission approval.

## Received course requirements and acceptance correction

The three-page guideline supplied by Ayden on December 1 requires a December 9
report, 10-25 pages, one column, single spacing, 14-point font, source code for
the programming option, and a PPT for one eight-minute presenter in Week 12.
Other members must be ready for questions/demo. Brightspace team registration
is mandatory for each member. See [the full review note](aadi-review-package.md#course-guideline-received-december-1).

The guideline prohibits AI-generated reports and states a confirmed violation
results in a zero course grade for all group members. Existing generated report
sources/exports are internal review notes, not accepted submission prose. The
team must write its own report; no permission exception is presumed.

- [ ] Each member verifies their Brightspace team registration.
- [ ] Team writes its own report from understood implementation/evidence.
- [ ] Aadi checks that team-authored report at 14 points, single spacing and one column is 10-25 pages; inspect every final page.
- [ ] Choose one presenter, prepare/verify a PPT and rehearse within eight minutes; other members prepare Q&A/demo.
- [ ] Confirm December 9 cutoff time, exact Week 12 presentation slot, upload destination and required file formats with course information/GA.

## Historical preparation checkpoints (not submission approval)

- [x] Assemble report, labelled architecture/screenshots, measured-results figure, references and attribution from the W5 source map.
- [x] Generate local Word report and setup/user guide using `tools/build_aadi_review.py`.
- [x] Render and inspect all nine report pages and both guide pages; correct duplicate architecture and table-row splitting.
- [x] Preserve source links and explicit limits on validation, timing, historical/mock screenshots and unfinished experiments.
- [x] Update the existing ten-slide review presentation for PR #68; inspect the changed slide. Full slide outline is in `aadi-review-package.md` for reviewers without Spaces access.
- [x] Keep group-sharing Word files and generated previews outside Git.
- [ ] Retain generated report exports only as internal reference. Inspect the independently team-written final report against the received requirements; prior nine/two-page render checks do not establish compliance.

Local handoff files: `output/documents/ML-DDoS-Detector-report-review.docx` and `output/documents/ML-DDoS-Detector-user-guide-review.docx`. Share these directly with the team; local paths are not collaborator download links. The editable deck is linked from the review package; collaborator access must be confirmed separately. Do not submit the generated report. Final team-authored documents need a separate inspection.

## Required reviews and final actions

| Owner | Outstanding action |
| --- | --- |
| Aadi / course coordinator | Apply the received guideline and team-authorship requirement; confirm the unstated citation/file/deadline details. |
| Ayden | Owner technical review is recorded on #67 and stale checklist/outline status refreshed; actual deck inspection, final scope and release freeze remain pending. |
| Ali | Independently verify assembled numbers and run final regression against that frozen revision. |
| Vince | Confirm infrastructure narrative, fresh setup and actual Linux runtime acceptance. |
| Mujtaba | Confirm lifecycle wording, workload evidence and accepted demonstration scope. |
| All contributors | Confirm attribution and return report/slide corrections. |
| Demo owners / team | Rehearse the accepted sequence and retain a real backup recording labelled with revision and scope. |
| Submission owner | Check course requirements, submit approved files and retain confirmation. |

S3, matched mitigation experiments and live acceptance are still incomplete as documented in `final-handoff-checklist.md`. W6 remains in review until these dependencies are accepted or the team approves an explicitly limited scope. Preparing documents does not complete the final release, recording or submission.
