# Week 5 owner verification and report handoff

November 26, 2026. Owner: Ayden, assisted by Codex. This records file integrity and draft report acceptance, not final-evaluation approval or Aadi approval.

## Completed

- Ali's independent review of the candidate rationale, fixed thresholds and guarded evaluator is [recorded on PR #52](https://github.com/aydsman/ML-DDoS-Detector/pull/52#pullrequestreview-6083217879). The preparation PR is merged into development at `f0d78862e791a2d26e482069a1826fcab3259ccb`.
- All eight actual data/manifest/model/metadata/validation files match the proposed inventory byte for byte. Fresh staged copies also match. No original artifact changed. The private staged set totals 2,197,240 bytes and remains outside Git.
- Python 3.12.10, NumPy 2.5.4, scikit-learn 1.9.1, SciPy 1.18.1 and joblib 1.6.0 match both packages. Feature order, input/model hash links, thresholds and disjoint recorded session IDs match. This checks existing reviewed bytes/metadata; it does not recreate lost raw-capture evidence.
- Raw timing samples reproduce the published 2,750-call summaries per model: forest median/p95 21.8073/38.51921 ms; scaler/MLP 1.1616/2.194705 ms. These are the November 21 laptop prediction timings, not new VM or full-system latency measurements.
- Ayden reviewed the architecture/ML contribution for draft report use. It distinguishes aggregate detection from source attribution, S2 validation from S3 final testing, sample/historical data from live monitoring, and block requests/records from confirmed active rules. Aadi still assembles the report.
- Fifteen existing final-evaluation and benchmark checks passed. The committed proposed freeze still refuses execution. No estimator was deserialized and no prediction, refit or S3 evaluation was performed for this verification.

The proposal document has two byte representations: the November 26 Windows owner checkout used UTF-8/CRLF (SHA-256 `de013945378376a5698596f160dacad6004ffd40bd498f43a286af010addd5c4`); the exact Git blob at preparation commit `3a800cc2c764527b53c035f4164aecc7f6ac1feb` uses UTF-8/LF (SHA-256 `a73acbe8def1c6741eaf68bcffc7cfa2d525ef9f385ffd5fef6d648be06a91bd`). These are document-byte checksums, not changes to the proposal or its eight artifact identities. Use the exact Git-blob bytes to reproduce the portable document check; keep each real artifact byte-for-byte unchanged.

The [bounded machine-readable record](reviews/week5-owner-verification-2026-11-26.json) contains hashes and scope. Local staging is `results/week5-owner-staging-2026-11-26` in the Week 5 preparation checkout; its private path map and actual artifacts are not committed. Copy that verified directory privately if another machine needs it, then rehash before use. It is not an approved evaluation release.

## December 1 owner candidate decision and remaining release gate

Under Ayden's request to complete the available owner work, retain the existing
Random Forest at 0.5 as the primary classifier. Keep the saved MLP at 0.5 and
the strict aggregate `packet_rate > 42` rule as comparisons. This follows
[Ali's candidate/protocol review](https://github.com/aydsman/ML-DDoS-Detector/pull/52#pullrequestreview-6083217879)
and the eight artifact identities in [the proposed inventory](week5-model-candidates.json).
The decision preserves the exercised integration path. The S2 tie does not
establish an accuracy advantage; the measured laptop MLP inference is faster.
Do not switch candidates or adjust thresholds after S3 outcomes are revealed.

Ayden explicitly confirmed on December 1 that he has not personally run a
model/rule on original S3 or seen its prediction/accuracy results. The response
is recorded in [#65](https://github.com/aydsman/ML-DDoS-Detector/issues/65#issuecomment-7317534033).
Other members' personal histories remain unresolved. This decision does not
certify unseen status across the team or release S3. The committed candidate
JSON remains `status: proposed`, `approval_ref: null`; no approved freeze is
created until the complete release checklist is satisfied. The clean operator
revision, current staged hashes, one-run output/attempt ledger and independent
outcome review remain prerequisites. No real estimator/S3 was opened for this
decision. The separate source-policy settings remain null/unapproved.

## Still required before S3

1. Preserve the December 1 primary/comparison choice and fixed inventory above. Confirm the unchanged staged bytes and reviewed release scope before authorizing S3; any unresolved candidate change keeps S3 withheld.
2. Confirm with the team that no prior held-out attempt exists. Record a single operator, clean tested code revision, environment and fresh output path in the external release ledger. A local output search cannot establish what happened on other machines.
3. Create an actually approved freeze tied to the review and verified artifacts. Do not relabel the committed proposal as approved merely because its hashes match.
4. Run the one planned three-method S3 comparison and preserve every outcome/exclusion. Independently review it, then finalize the result tables and report contribution. Do not retune or select a different model using S3.

## Separate Week 4 gate

The exporter/clock fixes in #54 are independently approved and merged, and Vince's new policy-calibration/validation plus attack-load runtime files have been supplied and owner-recounted. Ali's independent #66 review still needs access to the private original bytes/model. Ayden's #50 numerical proposal is review-only; Vince and Mujtaba still supply fresh Linux acceptance in #51 after the settings decision. The recordings do not replace historical S1/S2/S3. Four-mode service/mitigation experiments remain pending. No protection benefit or recovery result is invented here.

## What can be rehearsed now

Use [the presentation script](demo-rehearsal.md) for implemented architecture, the four dashboard views, honest data states, S2 results and limitations. It is a prepared outline; an actual team rehearsal, final report review and submission-ready package have not been completed by writing it.
