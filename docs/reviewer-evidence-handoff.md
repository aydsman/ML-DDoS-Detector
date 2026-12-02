# Private evidence handoff for Ali

Owner preparation, December 1, 2026. This responds to #66's original-byte/model
access finding; it does not claim that Ali has received access or approved data.

## Prepared package

`Ali-private-evidence-review-20261201.zip` — 13,510,739 bytes.

SHA-256: `bfe693194f2841de72b17bd5ad7dfba53e83b8a2c61868582d6f6865c88611ef`.

- Both original downloaded ZIPs are preserved byte-for-byte: November 28 A/B
  policy sessions, including both raw PCAPs; and December 1 runtime evidence.
- The trusted unchanged Random Forest, metadata, S2 validation and exact ML
  dependency pins are included. The model hash remains
  `44f2ae879b63414c8af7d7c1165e7a0d462c9545f6190f7a8a7b2f00aa9e9fe7`.
- A per-file SHA-256 inventory, extraction/review instructions and an optional
  portable owner-provided audit aid are included. The aid was exercised against
  all 1,863 policy windows and 701 runtime windows; its assertions reproduced
  the original feature/source/score checks, client totals and runtime statistics.
- No original classifier S3 dataset/results, retraining, live capture or firewall
  operations are included in this handoff.

## Access status

The ZIP is uploaded to a separate **Restricted** folder owned by Ayden in Google
Drive. The completed upload is visible in the folder; its access dialog lists
only Ayden. Vince's original folder grants Ayden viewer access and cannot be
used by Ayden to manage reviewer access or add this package.

Ali's actual Google account is needed before granting viewer access. Ayden
does not yet know it. Supply the account through the existing private team
channel; do not post personal account details or raw artifacts to this repository.
The private folder link is provided to Ayden in the project chat, not committed.

The bundle's local ZIP CRC/member hashes are verified. Completed browser upload
is confirmed; independent reviewer download/hash verification remains pending.
Do not mark the access or #66 review finding resolved until Ali can actually
download and inspect the files.

## Review scope

The aid is owner-provided code. Ali must inspect its logic or use an independent
implementation and record the tested source/model/input identities, findings
and limitations. Hash equality is not authentication of an unknown pickle;
load only the existing trusted team-trained package after verifying its source.

Retain the source-count/rate alternatives, excluded windows and streak resets.
Processing delay includes the close grace; scoring cost has a different timing
boundary. p95/p99 in this runtime handoff use lower observed order statistics.
Endpoint clocks, post-run revision provenance and unmeasured backlog remain
limitations. Monitor-only outcomes are not actual block/lifecycle or mitigation
benefit evidence. The numerical proposal remains unapproved under #50.
