# Aadi technical review package

December 1, 2026. Prepared with Codex from PR #66's current evidence-limited draft. This is a review handoff, not final approval, course-format acceptance or a submission receipt.

## Course guideline received December 1

Ayden supplied the three-page `Guideline (1).pdf`; reviewed text and rendered
pages 1-3. The PDF is not added to Git. It specifies a December 9 report deadline
(no cutoff time stated), 10-25 pages, one column, single spacing and 14-point
font. One member presents for eight minutes in the Week 12 class using a PPT;
other members must be ready for questions/demo. The programming option requires
source code and a report covering introduction, design, implementation and
performance. All members must be registered in their Brightspace team.

**Authorship correction:** the guideline explicitly prohibits AI-generated
reports and states a confirmed violation results in a zero course grade for all
group members. This existing AI-assisted draft and its Word exports are internal
reference material, not a submission-ready report. Team members must write the
submission themselves from evidence they understand; reformatting or lightly
paraphrasing the generated draft does not resolve this concern. Ask the GA/TA
about any uncertainty over permitted assistance; no exception is assumed.

Aadi's earlier nine-page, 10-point Word report does not meet the supplied page
and font requirements. Do not regenerate this AI-assisted report as a final
submission. An independently team-written report needs its own formatting and
page inspection. The ten-slide outline/deck is a review aid: the guideline
requires a PPT and an eight-minute delivery, not merely a Spaces viewer link.
Citation style, margins, whether references count toward length, exact deadline
time, presentation slot and submission file/destination details remain unstated.

## Deliverables

W5 assembly follow-up: see the [member-source map and acceptance checklist](w5-assembly-checklist.md). The report now embeds Ali's measured benign service figure, adds evaluation definitions/background, and includes Aadi's contribution and an appendix index. W4 PR #68 remains an unaccepted follow-up, not measured enforcement evidence.

- [Assembled report](project-report-draft.md): added dashboard narrative, architecture figure, labelled mock screenshots and numbered reference list. Original evidence qualifications and pending results remain.
- [Setup and user guide](setup-user-guide.md): mock, synthetic replay, recorded audit and live monitor prerequisites, operations and troubleshooting.
- [Exact W4 backend support request](aadi-backend-support.md): lifecycle identity/verification, freshness, capabilities, bounded history and proposed authenticated control semantics. This is a proposal for backend agreement.
- [Ten-slide technical review deck](page://page_61ab4f5f24788191b7b15d7c70b8d5c7): saved in Aadi's Spaces presentation. This is an owner viewer reference, not a claim that collaborator sharing has been granted. Slide content is reproduced below for review in GitHub.
- Local generated Word drafts are under gitignored `output/documents/`, built with `tools/build_aadi_review.py`. The group-sharing Word document stays off GitHub.

Word export status, W6: LibreOffice installation completed. Both Word drafts were rebuilt and rendered with `render_docx.py`; all nine report pages and both guide pages were visually inspected. The duplicate architecture export was removed, numbered references remain separate, and table rows cannot split across pages with repeated table headers. The historical full-height dashboard screenshot illustrates layout; the original repository image is available for detailed inspection. The course-guideline correction above supersedes the earlier provisional formatting and submission-readiness assumptions. The ten saved slide renders were visually inspected; slide 7 was refreshed for PR #68 and inspected again. See the [W6 review checklist](w6-aadi-review-checklist.md).

Owner source-review follow-up, December 1: Linux/uv and explicit-venv instructions
were corrected and the final editorial paragraph was brought into line with the
assembled draft. Do not submit regenerated AI-assisted report exports; a team-authored submission
requires separate formatting and inspection against the received guideline. The Spaces deck could not be opened through
Ayden's current Pages connection; the ten-slide repository outline was available
for technical review, while direct artifact inspection/sharing remains pending.

Latest owner follow-up: #61/#62/#54 are merged, with independent approval for
the #62 setup and #54 offline exporter/clock fixes. The repository outline below
is refreshed for the actual owner raw/runtime recount; the saved private deck
has not been edited or inspected by this follow-up. Aadi must export/share and
refresh that actual PPT. No generated report source or Word export was rewritten.
Ali's private original/model access and independent numerical acceptance remain
open. Combined development `8916464` passes 641 Python / 39 frontend checks
with four optional Python skips; this is separate from the older branch checkpoint.

Regression checkpoint on this documentation branch: 597 Python tests passed, 4 skipped; all 39 frontend checks passed. This is a pre-review checkpoint, not a final-build sign-off. Report numbers were checked for consistent transcription against the contributor records, not remeasured from raw experiments. Final independent numerical approval remains Ali's task.

## Presentation sequence

1. ML DDoS Detector: scope, team and review status.
2. Detection versus enforcement: aggregate model score and separate attribution.
3. Shared pipeline: PCAP/Linux capture, one-second windows, audit/API/dashboard.
4. S2 validation: RF/MLP TN 300, TP 250 and no errors; rate TN 296, FP 4, TP 250. S3 is not reported.
5. Different timing boundaries: RF/MLP laptop medians 21.807/1.162 ms; archived benign 418/418 attempted HTTP responses, 173 scored windows with no alerts. No mitigation-benefit claim.
6. Bounded owner policy/runtime evidence: 50 original + 35 runtime inventory files match; raw packets reproduce 1,863 policy and 701 attack-load monitor windows. Runtime client has 14,000/14,000 successful responses; processing-delay median/p95/max is 1.007/1.042/1.051 s including grace. These are owner-recounted monitor-only observations; Ali's independent original/model review needs access, and clock/backlog/revision limitations remain.
7. W4 support: PR #68 supplies an opt-in bridge and labelled simulation; runtime wiring and independent Linux acceptance remain pending. No historical record is displayed as current protection.
8. Portable A1 demonstration: synthetic model/replay, historical API data. A2/B require lab acceptance.
9. Final gates: team-authored report in the supplied format, PPT/eight-minute delivery, S3/release freeze or disclosed limits, independent acceptance and numerical audit.
10. Sources and technical review: project evidence, library/dataset context, owner approvals.

## Decisions requested from Ayden

1. Review the assembled narrative and explicit evidence limits against PR #66. Ali verifies numerical claims, Vince verifies source/runtime limits, and Mujtaba verifies lifecycle wording.
2. Review PR #68's opt-in control bridge and examples, agree runtime wiring and complete independent Linux acceptance. Development remains monitor-only; simulated controls do not establish live protection.
3. Apply the received guideline: team-authored report, 10-25 pages, one column, single spacing, 14-point font; December 9 deadline; PPT and one eight-minute presenter. Confirm only the details the PDF leaves unstated.
4. Choose the accepted final scope and revision. No S3 data was opened, model fitted, policy defaults changed, or firewall/traffic operation performed by this assembly.
5. Obtain final-build regression and report-number audit, owner sign-offs, rehearsal and a real backup recording. Current passing tests do not certify those outcomes.
