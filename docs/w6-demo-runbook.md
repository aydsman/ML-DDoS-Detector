# W6 demonstration runbook

Owner: Mujtaba. W6 task: [prepare and verify reliable demo scenarios](https://trello.com/c/3Ui5bGIm).
Planning deadline November 30, 2026, 5:00 p.m. America/Toronto.

This selects the demonstration scenarios, records what was verified offline on a
Windows machine at the revision below, and lists the lab steps still required for
a live demonstration and its backup recording. **No rehearsal has been performed
and no backup recording exists yet.** Nothing here is an accuracy or mitigation
result. Live sending, firewall changes and the enforcement segment remain blocked
on the same approvals as [#51](https://github.com/aydsman/ML-DDoS-Detector/issues/51).

## Demonstration shape

Three segments, kept separate because their prerequisites differ. A segment is
only presented if its own prerequisite line is satisfied.

| Segment | What it shows | Prerequisite | Repeatable without the lab |
| --- | --- | --- | --- |
| A1 | Reference traffic is parsed, windowed and scored; the policy path produces no candidates under unset thresholds | Python 3.12 environment only | Yes: fixed pcap replay |
| A2 | The same pipeline on live lab traffic, monitor-only | Isolated lab, `enp0s8`, trusted model | No |
| B | Requested block, verified install, expiry without new packets, unblock and reset | Approved settings (#49/#50), lab root | No |

A1 is the fallback. If the lab is unavailable on the day, run A1 and present the
retained B evidence, and say plainly that it is a replay.

## A1: deterministic replay

Create the output parent first; the monitor log is created exclusively and an
existing file is refused. Use a new log name each run.

```powershell
# Detection: parse the fixture, score each window, write the audit log.
.\.venv\Scripts\python.exe -m ddos_detector.monitor `
  --replay tests/fixtures/week2/synthetic-mixed-boundaries.pcap `
  --victim 10.10.10.10 --model results/w4-smoke/model `
  --log results/w6-demo/monitor-replay.jsonl

# Same windows through the policy runner in monitor-only mode.
.\.venv\Scripts\python.exe -m ddos_detector.mitigate `
  --replay tests/fixtures/week2/synthetic-mixed-boundaries.pcap `
  --model results/w4-smoke/model --config docs/policy-defaults.json `
  --log results/w6-demo/mitigate-replay.jsonl
```

Both are read-only over the fixture: no socket, no interface, no firewall
transport and no journal are created in monitor-only mode. The model is
`data_kind: synthetic`, so its scores check the wiring and are not evidence of
detection accuracy. The committed thresholds in `docs/policy-defaults.json` are
null, so no source can qualify and no block is requested. State that on screen
rather than presenting an empty block list as a successful mitigation.

## A2: live lab traffic (monitor-only)

Run from the repository root on `ddos-server`, on the internal interface, after
confirming the address with `ip -br a` with Vince present.

```sh
sudo PYTHONPATH=. .venv/bin/python -m ddos_detector.monitor \
  --interface enp0s8 --victim 10.10.10.10 --window 1 \
  --model results/<trusted-model> --duration 60 \
  --log results/w6-demo/live-$(date -u +%Y%m%d-%H%M%S).jsonl
```

Also copy `deploy/monitor.env.example` to `deploy/monitor.env` and use
`scripts/monitor-start.sh` / `scripts/monitor-stop.sh` if the segment should
show the supported start/stop path instead of a foreground run. Those scripts
are the subject of open draft PR #41 and still need an independent Linux
re-test, so do not present them as verified.

## Workload settings

| Segment | Traffic | Settings | Reason |
| --- | --- | --- | --- |
| A2 | Legitimate HTTP | `--rate 2 --duration 10 --concurrency 4` | Inside the reviewed 1-2 req/s starting range |
| A2 / B | SYN attack | 160 packets/s, 60 s, port 80 | Matches the [#49](https://github.com/aydsman/ML-DDoS-Detector/issues/49) workload plan |
| A2 / B | UDP attack | 160 packets/s, 60 s, port 9999 | Same plan, second protocol |

Both attack settings are within the module limits (1-1000 packets/s, positive
duration up to 60 s, at most 10,000 scheduled packets). At 160 packets/s for
60 s the planned budget is 9,600 packets per run. Preview first and show the
plan; add `--execute` only on the attacker VM:

```powershell
.\.venv\Scripts\python.exe -m ddos_detector.scenarios --protocol syn --rate 160 --duration 60
.\.venv\Scripts\python.exe -m ddos_detector.scenarios --protocol udp --port 9999 --rate 160 --duration 60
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
| `results/w4-smoke/model/model.joblib` | `a607cec2673ff0dfb87a7f888733bf5ffd06840c96851e8c2ac96b7f0eb471f6` |
| `docs/policy-defaults.json` | `75c410074c0fb7b62044a1bb42ae98c33f4e47c40a1a07e1d6b65c556585a973` |

`results/` is gitignored, so the smoke model and every log stay local. Copy them
into the demonstration folder manually and keep them off GitHub.

## Verified offline, November 30, 2026

On `docs/mujtaba-w6-demo-runbook` off `development` (`e09be86`), Windows 11,
Python 3.12.10:

| Check | Command | Result |
| --- | --- | --- |
| Full suite | `pytest -q` | 621 passed, 4 skipped (optional lab/host-dependent) |
| Lifecycle focus | `pytest tests/test_enforcement.py tests/test_mitigate.py tests/test_firewall.py tests/test_firewall_cli.py tests/test_firewall_recovery.py tests/test_scenarios.py tests/test_http_client_accounting.py -q` | 149 passed |
| A1 detection replay | `ddos_detector.monitor --replay ...` | exit 0, 3 windows scored, `predicted_attack: 0`, terminal `status: completed` |
| A1 policy replay | `ddos_detector.mitigate --replay ... --config docs/policy-defaults.json` | exit 0, `mode: monitor_only`, no transport or journal created |
| Attack previews | `ddos_detector.scenarios --protocol syn/udp --rate 160 --duration 60` | `mode: plan_only`, `packet_budget: 9600` each, no socket opened |

These cover parsing, windowing, scoring, policy eligibility, expiry, removal and
reset **logic**. They do not cover live capture, real packet delivery, kernel
rules or repeated lab trials.

## Still required before the demonstration

- [ ] Confirm the frozen demo environment and presentation plan with Ayden (W6
      `H8Crf44H`) so A1/A2/B match what the presentation claims.
- [ ] Run A2 once with Vince: whose screen shows which terminal, and which log
      file is shown at the end.
- [ ] Obtain approved settings for segment B (#49, then #50). Until then B runs
      monitor-only and the demonstration says so.
- [ ] Run B once end to end: block, verify, release with no new packets,
      externally remove a rule, then reset.
- [ ] Rehearse the whole sequence twice from a clean lab state and record the
      second run as the backup.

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
- Capture A1 and one successful A2/B pass. If only the lab pass exists, the
  backup is not usable without the lab.
- Keep the recording, the JSONL logs, the exported run directories and the
  ruleset before/after files in one folder under `results/w6-demo/`. That folder
  stays out of Git.
- Label the recording with the revision, the pinned hashes above and whether it
  was replay or live. Do not reuse an older recording without re-checking the
  hashes.

## What this does not show

The demonstration shows that the components run and that the lifecycle behaves
as implemented. It does not show detection accuracy, a validated source-policy
threshold, or that any mitigation improves availability. Benign and attack rates
overlap in the current evidence, so segment B stays monitor-only until Ayden
approves settings. Do not present the aggregate alert as a per-source verdict or
an empty block list as successful protection.
