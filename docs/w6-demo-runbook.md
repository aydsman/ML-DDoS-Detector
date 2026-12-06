# W6 demonstration runbook

Owner: Mujtaba. W6 task: [prepare and verify reliable demo scenarios](https://trello.com/c/3Ui5bGIm).
Planning deadline November 30, 2026, 5:00 p.m. America/Toronto.

This selects the demonstration scenarios, records what was verified offline on a
Windows machine at the revision below, and lists the steps for the live
demonstration and its backup recording. The A1 segment has a recorded backup (see
[Backup recording](#backup-recording)); the full A1+A2+B timed rehearsal is still
pending. Nothing here is an accuracy or mitigation result. The live and
enforcement segments use the settings and accepted lab evidence recorded in
[#51](https://github.com/aydsman/ML-DDoS-Detector/issues/51).

## Demonstration shape

Three segments, kept separate because their prerequisites differ. A segment is
only presented if its own prerequisite line is satisfied.

| Segment | What it shows | Prerequisite | Repeatable without the lab |
| --- | --- | --- | --- |
| A1 | Reference traffic is parsed, windowed, scored and shown as recorded data in the dashboard | Python 3.12 environment only | Yes: fixed pcap replay |
| A2 | The same pipeline on live lab traffic, monitor-only | Isolated lab, `enp0s8`, trusted model | No |
| B | Requested block, verified install, expiry without new packets, unblock and reset | Approved settings (#49/#50), lab root | No |

A1 is the fallback. If the lab is unavailable on the day, run A1. Present B evidence only if the team has actually accepted and retained it; otherwise state that enforcement acceptance is incomplete. Label A1 as a synthetic replay.

## A1: deterministic replay

A1 uses only modules already on `development`. It does not require draft #47
and does not exercise the automatic policy or firewall. Run from the repository
root using its Python 3.12 environment. The commands below create a new synthetic
model; they never load or score the original held-out S3 data.

Windows PowerShell (use a fresh output directory if one already exists):

```powershell
New-Item -ItemType Directory -Force results/w6-demo | Out-Null
.\.venv\Scripts\python.exe -m tools.create_training_demo results/w6-demo/source
.\.venv\Scripts\python.exe -m ddos_detector.training train `
  --records results/w6-demo/source/records.json `
  --manifest results/w6-demo/source/manifest.json `
  --output results/w6-demo/model --allow-synthetic
.\.venv\Scripts\python.exe -m ddos_detector.monitor `
  --replay tests/fixtures/week2/synthetic-mixed-boundaries.pcap `
  --victim 10.10.10.10 --model results/w6-demo/model `
  --log results/w6-demo/monitor-replay.jsonl
.\.venv\Scripts\python.exe -m ddos_detector.api `
  --audit-log results/w6-demo/monitor-replay.jsonl --port 8002
```

For Linux, create the parent with `mkdir -p results/w6-demo`, use
`./.venv/bin/python` for the same modules/arguments and replace PowerShell's
backtick continuations with shell backslashes. No capture privileges are needed.
The source/model directories and monitor log are created exclusively; do not
silently overwrite an earlier rehearsal.

Open `http://127.0.0.1:8002/frontend/?source=api` on that computer. Keep the API
process running while viewing it; stop it with Ctrl+C. The log is a completed
replay, so the dashboard must identify it as recorded/historical, not live.

The model is `data_kind: synthetic`: its scores check the wiring and are not
project detection-accuracy results. No interface, firewall transport or journal
is used. Empty blocks mean this is monitor-only; they do not prove protection.
An optional policy replay requires the integrated #68 branch and its own
configuration/evidence. It is deliberately outside this portable fallback.

## A2: live lab traffic (monitor-only)

Run from the repository root on `ddos-server`, on the internal interface, after
confirming the address with `ip -br a` with Vince present.

```sh
mkdir -p results/w6-demo
sudo PYTHONPATH=. .venv/bin/python -m ddos_detector.api \
  --interface enp0s8 --victim 10.10.10.10 \
  --model results/week2-model --duration 60 --port 8002 \
  --log results/w6-demo/live-$(date -u +%Y%m%d-%H%M%S).jsonl
```

First extract the trusted handoff into `results/week2-model` and install its
`model-requirements.txt` using the same venv interpreter, following
[the monitor setup](monitor.md#trained-model-transfer). A generic fresh install
may resolve incompatible ML versions. Keep the API process alive and open
`http://127.0.0.1:8002/frontend/?source=api` on the server (or through the existing
team SSH tunnel). Before the first finalized window, the current store reports capture `stopped`
and freshness `empty`; it does not claim capture readiness. More than five
seconds without an initial/fresh window becomes `error`/`stale`. This behavior
was reproduced in the owner recheck; an immediate `error`/`unavailable` was not.
Investigate persistent errors after incoming traffic rather than calling them ready.

Optionally copy `deploy/monitor.env.example` to `deploy/monitor.env` and use
`scripts/monitor-start.sh` / `scripts/monitor-stop.sh` if the segment should
show the supported start/stop path instead of a foreground run. They are in #68
and passed the Dec 6 Linux start/stop check: dry run, start, second start
refused, clean stop and no nft tables. The foreground API command above remains
the default for the demonstration.

## Workload settings

| Segment | Traffic | Settings | Reason |
| --- | --- | --- | --- |
| A2 | Legitimate HTTP | `--target http://10.10.10.10/ --rate 20 --duration 60 --concurrency 1` | Matches the accepted 20 req/s client rate and stays up through the 30 s attack |
| A2 / B | SYN attack | 250 packets/s, 30 s, port 80 | Accepted `-a`/`-b` and Dec 6 package-check setting |
| A2 / B | UDP attack | 250 packets/s, 30 s, port 9999 | Same setting, second protocol |

On the client VM redirect the HTTP client's stdout to a new file; do not print
its large final JSON report to the VirtualBox console. Retain its run directory
and actual completed/failed/skipped request counts.

Both attack settings are within the module limits (1-1000 packets/s, positive
duration up to 60 s, at most 10,000 scheduled packets). At 250 packets/s for
30 s the planned budget is 7,500 packets per run. Preview first and show the
plan; add `--execute` only on the attacker VM:

```powershell
.\.venv\Scripts\python.exe -m ddos_detector.scenarios --protocol syn --rate 250 --duration 30
.\.venv\Scripts\python.exe -m ddos_detector.scenarios --protocol udp --port 9999 --rate 250 --duration 30
```

An open UDP service is not required to send, closed ports can produce ICMP
responses, and TCP SYNs do not complete a handshake. Capture on the server so
those host-generated replies are distinguishable from the offered traffic.

## Determinism pins

Rehearse and record against these exact inputs. A changed hash means the
recording no longer matches the presented scenario.

| Input | SHA-256 |
| --- | --- |
| `tests/fixtures/week2/synthetic-mixed-boundaries.pcap` | `24fe5e4c1189fa69a0c89e4130673700a12f2345194d87878edd55ec80da366a` |
| `results/w6-demo/model/model.joblib` | `a607cec2673ff0dfb87a7f888733bf5ffd06840c96851e8c2ac96b7f0eb471f6` |

The synthetic model pin assumes the documented Python/ML versions; record the
actual regenerated model hash if its serialization differs and investigate the
environment. A1 uses no policy configuration, so no policy checksum is asserted.
Any later B configuration must identify its reviewed branch and exact bytes;
never compare a Windows CRLF checkout hash to an LF Git blob.

`results/` is gitignored, so the smoke model and every log stay local. Copy them
into the demonstration folder manually and keep them off GitHub.

## Verified offline, November 30, 2026

The earlier 621-pass/149-pass table and policy-replay result could not be
attributed to this branch: `ddos_detector.mitigate` and its enforcement tests
are only on draft #47. Those counts are withdrawn as evidence for this runbook.
The owner correction limits A1 to the monitor/API path that exists on
`development`; fresh checks are recorded in the PR review at their tested commit.
No independent Linux or firewall acceptance is inferred from Windows checks.

## Still required before the demonstration

- [ ] Confirm the frozen demo environment and presentation plan with Ayden (W6
      `H8Crf44H`) so A1/A2/B match what the presentation claims.
- [ ] Agree the A2 screen and terminal choreography with Vince; the `-a`/`-b`
      logs, run directories and dashboard views are the evidence to show.
- [x] Obtain approved settings for segment B (#49, then #50): `1c82beb0...`,
      250 packets/s and 20 req/s.
- [ ] Run B in one continuous demo: block, verify, release with no new packets,
      externally remove a rule, then reset. The separate cases already pass in
      #51, but they have not been shown in one run.
- [ ] Rehearse the whole sequence twice from a clean lab state and record the
      second run as the backup. Only the A1 backup exists now.

## Reset between segments

1. Stop the workload (Ctrl+C the client and any scenario run) before changing
   mode or resetting a trial.
2. Stop capture with `scripts/monitor-stop.sh` or Ctrl+C and confirm the log ends
   with a completed status record.
3. Run verified cleanup with the original configuration and state:

   ```sh
   sudo .venv/bin/python -m ddos_detector.firewall_cli cleanup --execute \
     --config results/firewall/lab-config.json
   ```

4. Repeat the cleanup to check it is a no-op, and confirm the owned
   `ip ml_ddos_lab` table is absent with `sudo nft list ruleset`.
5. Never reset by deleting the journal or flushing nft. An unresolved
   reservation is a failed reset.

## Backup recording

- Record the terminal window and the dashboard, not a slide, so the log path,
  the model hash and the exit code are visible.
- A1 has a recorded backup: `results/w6-demo-2026-12-03/a1-replay-backup.mp4`
  (80 s, 1920x1140, SHA-256
  `a3fc719190a6eee6ad0443e18dc5f52fa76230689a90f53f4525d1bdd9760750`,
  1,658,674 bytes), labelled recorded replay. Capture one successful A2/B pass
  during the rehearsal; do not describe an absent A2/B recording as ready.
- Keep the recording, the JSONL logs, the exported run directories and the
  ruleset before/after files in one folder under `results/w6-demo/`. That folder
  stays out of Git.
- Label the recording with the revision, the pinned hashes above and whether it
  was replay or live. Do not reuse an older recording without re-checking the
  hashes.

## What this does not show

The demonstration shows that the components run and that the lifecycle behaves
as implemented. It does not show detection accuracy, a validated source-policy
threshold, or that any mitigation improves availability. The policy recordings
use the accepted #51 settings and cannot establish broad benign/attack separation
by themselves. Segment B is presented only with the accepted lab evidence; do not
present the aggregate alert as a per-source verdict or an empty block list as
successful protection.
