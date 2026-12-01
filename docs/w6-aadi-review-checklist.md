# Aadi W6 review checklist

Prepared December 1, 2026. Review package, not final submission approval.

## Prepared and verified

- [x] Assemble report, labelled architecture/screenshots, measured-results figure, references and attribution from the W5 source map.
- [x] Generate local Word report and setup/user guide using `tools/build_aadi_review.py`.
- [x] Render and inspect all nine report pages and both guide pages; correct duplicate architecture and table-row splitting.
- [x] Preserve source links and explicit limits on validation, timing, historical/mock screenshots and unfinished experiments.
- [x] Update the existing ten-slide review presentation for PR #68; inspect the changed slide. Full slide outline is in `aadi-review-package.md` for reviewers without Spaces access.
- [x] Keep group-sharing Word files and generated previews outside Git.
- [ ] Rebuild and re-inspect the Word exports after the owner's December 1 Linux/venv guide and editorial source corrections. Earlier nine/two-page render observations apply to Aadi's preceding source revision, not automatically to these edits.

Local handoff files: `output/documents/ML-DDoS-Detector-report-review.docx` and `output/documents/ML-DDoS-Detector-user-guide-review.docx`. Share these directly with the team; local paths are not collaborator download links. The editable deck is linked from the review package; collaborator access must be confirmed separately. Rebuild documents if the source changes.

## Required reviews and final actions

| Owner | Outstanding action |
| --- | --- |
| Aadi / course coordinator | Supply actual rubric, required reference style, page/talk limits and submission files; apply any resulting edits. |
| Ayden | Technical review of PR #67, agree final scope and freeze revision after reviewed merges. |
| Ali | Independently verify assembled numbers and run final regression against that frozen revision. |
| Vince | Confirm infrastructure narrative, fresh setup and actual Linux runtime acceptance. |
| Mujtaba | Confirm lifecycle wording, workload evidence and accepted demonstration scope. |
| All contributors | Confirm attribution and return report/slide corrections. |
| Demo owners / team | Rehearse the accepted sequence and retain a real backup recording labelled with revision and scope. |
| Submission owner | Check course requirements, submit approved files and retain confirmation. |

S3, matched mitigation experiments and live acceptance are still incomplete as documented in `final-handoff-checklist.md`. W6 remains in review until these dependencies are accepted or the team approves an explicitly limited scope. Preparing documents does not complete the final release, recording or submission.
