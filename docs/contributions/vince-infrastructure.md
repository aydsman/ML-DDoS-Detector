# Lab infrastructure and packet processing

Author: Vince. Updated December 6, 2026 (first draft November 26). This is input for report sections 3 (architecture, capture side), 4 (lab and reproducibility) and 5 (dataset and features, capture side). It is internal reference material for the team-written report, not submission text (see [AGENTS.md](../../AGENTS.md) and issue #74). Every result below was measured in the isolated lab and is named with its session. Raw evidence stays outside Git.

## Isolated lab

The lab is three Ubuntu Server VMs on one Windows host running VirtualBox. Each VM has two network adapters:

| VM | Role | Lab address (`enp0s8`) |
| --- | --- | --- |
| `ddos-server` | Protected nginx web server, capture point, detector, firewall owner | 10.10.10.10/24 |
| `ddos-client` | Legitimate HTTP client | 10.10.10.20/24 |
| `ddos-attacker` | Controlled SYN/UDP traffic (project scenario runner) | 10.10.10.30/24 |

`enp0s8` is attached to the VirtualBox internal network `ddoslab`, which has no adapter on the host, so lab traffic can't reach the host or the internet. `enp0s3` is a NAT adapter used only for SSH from the host (forwarded ports 2222–2224) and for package installation. It is never monitored or blocked, and its link is switched off for the whole of every traffic session. The NAT adapter has a static address because the DHCP lease installed extra host routes that sent lab traffic out through NAT. The symptom was `ttl=61` replies and HTTP timeouts. Build commands, clone fixes (machine ID, SSH host keys, netplan MAC pin) and the capture check are in [lab-setup.md](../lab-setup.md).

The capture check sends 10 SYN packets from the attacker. The server's `enp0s8` saw 30 frames: 10 SYNs, 10 SYN-ACKs and 10 RSTs, with 0 kernel drops. This checks the capture point, not end-to-end loss.

**History.** The original VMs and the raw captures stored with them were lost when the host PC was reset on November 21, 2026 (issue #49). The lab was rebuilt from lab-setup.md on the same host on November 25–26, which doubled as a fresh-deployment check. Results recorded before the reset stay tied to the original VMs.

**Environment for the accepted runs (November 28 – December 3, 2026).**

| Item | Value |
| --- | --- |
| Host | Windows 11 Home, Intel Core Ultra 7 265K, 32 GB RAM. Hyper-V/VBS turned off so VirtualBox uses VT-x directly |
| Hypervisor | VirtualBox 7.2.22r175245, VMs run headless |
| Guests (all three) | Ubuntu Server 26.04.1 LTS, kernel 7.0.0-44-generic, 2 vCPU, 2048 MB, 15 GB disk. Client and attacker boot with `idle=poll` |
| Interfaces | `enp0s3` NAT 10.0.2.15/24 static (management only); `enp0s8` on `ddoslab` |
| Server tools | nginx 1.28.3, tcpdump 4.99.6 / libpcap 1.10.6, nftables |
| Detector runtime | Python 3.12.16 (installed with uv 0.13.10, since the system Python is 3.14), one venv per tested revision; numpy 2.5.4, scipy 1.18.1, scikit-learn 1.9.1, joblib 1.6.0, scapy 2.8.0, fastapi 0.161.1, uvicorn 0.54.0 (`identity-server.txt`, session w4-integrated-2026-12-03-b) |
| Model | Trusted week-2 Random Forest, `model.joblib` SHA-256 `44f2ae87…aa9e9fe7`, threshold 0.5, unchanged in every session |
| Test suite at `6e00169` | Client and attacker: 768 passed, 7 skipped. Server: same, except a known timing flake in `tests/test_http_client.py` (see Limitations) |
| Timing gate | `tools/lab_timing_check.py`: attacker about 99% of its scheduled 160 pkt/s, client 100% of 20 req/s |

**Why the host settings matter.** The first attempts at re-recording failed the timing gate, with the attacker sending only 84–90% of its schedule. Two things fixed it. First, turning off Hyper-V and virtualization-based security on the host lets VirtualBox use VT-x instead of running on top of the Hyper-V layer. Second, `idle=poll` in the client and attacker stops halted virtual CPUs from waking late: a 5 ms sleep had been taking about 8.7 ms. The cost is two busy host threads per VM. These are lab-host settings, not instructions for teammates' machines.

**Trusted model runtime.** The model package refuses to load unless the ML library versions match exactly. A plain install of `requirements.txt` can resolve a newer NumPy, so the model's own `model-requirements.txt` from the restricted handoff is installed alongside it.

## Packet-processing pipeline

Offline pcaps and live capture share one code path, so a model trained on saved captures sees the same feature definitions at runtime:

1. **Frame source.** `pcap.py` reads classic Ethernet pcaps. `capture.py` reads frames from a Linux AF_PACKET socket (standard library only; requires root or CAP_NET_RAW) on the interface named with `--interface`.
2. **Frame parsing and selection.** `frames.py` parses Ethernet and IPv4 and keeps only inbound packets addressed to the protected server.
3. **Normalization.** `normalize.py` turns each IPv4 packet into the shared record (timestamp, source, protocol, size, TCP flags). Non-IP, IPv6, unsupported protocols and invalid or incomplete IPv4 headers are skipped and counted by reason. Packet size is the IPv4 Total Length, not the captured byte count. Non-first fragments count toward packet, byte, protocol and source totals, but their TCP flags are recorded as unknown rather than guessed.
4. **Windowing.** `aggregate.py` assigns packets to one-second windows aligned to Unix epoch seconds (start inclusive, end exclusive). A window closes when a packet or the clock passes its end plus a one-second grace period, so a quiet link still closes windows. At most 10,000 distinct sources are tracked per window. Beyond that the window is marked `capped` and is excluded from training and scoring. Size statistics come from a per-size histogram, so closing a window doesn't scale with its packet count.
5. **Features.** `features.py` computes the twelve version-one features in the fixed order of [feature-contract.md](../feature-contract.md).

`offline.py` and `live.py` are thin drivers around this path. `tests/test_live.py` checks that the same frames give identical records through both. `tools/verify_pcap_features.py` recomputes every window independently from tshark or Scapy output. It agreed with the package on nine lab captures (PR #18).

**Measured silence versus missing data.** No record is written for a window without packets, because the aggregator can't tell a quiet link from a capture gap. If the frame source fails, the pipeline reports `unavailable`, discards windows with incomplete coverage and reports the gap. It never zero-fills. When capture stops, the window in progress is dropped rather than emitted half-measured.

## Monitor runtime and operation

`monitor.py` scores each finished window with a saved model package and appends one JSON line per window to a new audit file (an existing file is refused). It never touches the firewall. Each live window records `processing_delay_s`, the time from the window's end to the start of scoring, and `scoring_s`, the model's own time. Neither is full alert delivery latency. The final status record reports skips, late-dropped packets, capture gaps, kernel drop counters of the capture socket and the maximum processing delay. See [monitor.md](../monitor.md).

The start and stop scripts first proposed in PR #41 are now part of the final integration PR #68:
- Start reports success only after the monitor writes its first status record.
- Start and stop share a lock, and a second start is refused.
- Stop signals a process only if its PID, start time and command line all match the state file.
- The management interface `enp0s3` is refused as a capture interface.

They passed on the real lab in session w4-integrated-2026-12-03-a: dry run, start (first status record written), stop ("monitor stopped cleanly", exit 0), and no firewall tables left behind.

## Lab session method

All sessions since the rebuild follow the runbook in [lab-policy-sessions.md](../lab-policy-sessions.md):

- **Isolation.** The NAT links of all three VMs are off for the whole traffic period, so the lab network holds only the server, client and attacker. Because SSH is unavailable then, every step is armed beforehand as a timed `systemd-run` job, and the host records the server console with `VBoxManage screenshotpng`.
- **Clocks.** NTP (chrony) is stopped on all three VMs from the first clock sample to the last. Clock samples taken before and after bracket each capture, and the export corrects each VM's offset and reports the remaining uncertainty.
- **Identity.** Each session records the Git revision, Python version and installed packages on every VM, plus the SHA-256 of the model and the local policy file.
- **Client output.** The client's final report goes to a file, never to the VM console. Printing about 170,000 lines to the console caused a guest soft lockup once (after the capture had ended, so no data was affected).
- **Failures are kept.** A failed or partial session is kept as recorded and the affected cases are run again under a new session ID. Sessions are never spliced.
- **Evidence.** Raw captures, logs and snapshots stay outside Git in two copies (local disk and Google Drive) checked against a SHA-256 list. Each VM gets a powered-off snapshot after the session, and OVA exports of all three VMs are kept the same way.

## Lab results

### Policy sessions, November 28 (issue #49)

Two new sessions, recorded at `eb90aae` (PR #54). They are not replacements for the lost S1/S2.

| | `policy-calibration-2026-11-28-a` | `policy-validation-2026-11-28-b` |
| --- | --- | --- |
| tcpdump on `enp0s8` | 171,354 captured, 0 kernel drops | 171,347 captured, 0 kernel drops |
| Attack runs, sent = captured | 6/6 | 6/6 |
| Client | 18,600/18,600 HTTP 2xx, no skips | 18,600/18,600 HTTP 2xx, no skips |
| Clock uncertainty (limit 2.5 s) | 7.0 ms or less | 1.3 ms or less |
| Windows: total / eligible / excluded | 931 / 844 / 87 | 932 / 852 / 80 |
| Window packet-count mismatches | 0 | 0 |

Both exports were valid for scoring. The trusted model classified every eligible window in both sessions correctly (A: 311/311 attack, 533/533 benign; B: 318/318, 534/534). Ayden's reconciliation (PR #66) reproduced the scores of all 1,863 windows. These sessions supplied the per-source evidence for the lab-only policy settings approved in #50: TCP above 300, SYN above 150 or UDP above 150 packets/s from one source, at least half of the window's packets, for 3 consecutive windows, windows at most 2 s old, 300 s blocks, at most 20 active blocks.

### Monitor under attack load, December 1 (`policy-runtime-2026-12-01-a`)

A live monitor run with six attack runs at about 160 packets/s and the client at 20 requests/s:

- 701 of 701 windows scored, with 0 late-dropped packets, 0 capture gaps and 0 discarded partial windows.
- Processing delay: median 1.007 s, 95th percentile 1.042 s, maximum 1.051 s. Model scoring: median 2.5 ms, maximum 9 ms.
- Three separate drop measurements, all zero: tcpdump on `enp0s8` captured 157,520 frames with 0 dropped by the kernel; the monitor's capture socket reported `kernel_packets` 157,520 and `kernel_drops` 0 when capture ended; the `enp0s8` receive-drop counter did not change. The two 157,520 totals are separate counters. They do not show that the monitor socket received the same frames as tcpdump.
- Of those frames, 114,424 were inbound IPv4 packets to the server and entered the windows (the monitor skipped 44 non-IP, 43,046 not inbound and 6 IPv6). Ayden's independent recount of the pcap selected the same 114,424 packets and recreated all 701 windows and scores ([December 1 evidence reconciliation](https://github.com/aydsman/ML-DDoS-Detector/blob/cdb76bc87a257df52efc59a8076f2afd935e7393/docs/policy-evidence-owner-review.md#drive-raw-capture-and-attack-load-follow-up-december-1), in #68).
- Monitor process: about 157 MB resident; CPU median 1% of one core, 99th percentile 4%.
- Every attack run had sent = captured (6/6). Client: 14,000/14,000 HTTP 2xx.
- Backlog was not measured, because the monitor has no queue counter. The processing delay is the nearest signal.
- Revision: the run log's revision field is blank, because the root-run scripts could not read the Git checkout. The revisions were recorded after the run, as the lab user (`revisions.txt`): all three VMs at `eb90aae`, clean, and the monitor from a clean worktree of the #41 head `9e8bf1d`.

### Integrated detection and mitigation, December 3 (issue #51)

Two sessions on the final integration PR #68, with the approved policy in automatic mode. The attacker sent 250 packets/s from 10.10.10.30 with no spoofing, and the client sent 20 requests/s throughout.

- **w4-integrated-2026-12-03-a** at `cdb76bc` ran every case.
- **w4-integrated-2026-12-03-b** at `6e00169` re-ran only the four cases affected by the defect found in -a.

| Case | Result | Observed |
| --- | --- | --- |
| Start/stop scripts | pass (-a) | As described under Monitor runtime |
| 01 Normal client | pass (-a) | No candidates, no rules |
| 02 SYN block | pass (-a) | Block requested 4 s after the flood started (3 windows, 249 SYN/s, share 0.93); one owned drop rule, verified installed |
| 03 UDP block | pass (-a) | Block requested 4 s after the flood started (share 0.86) |
| 04 Duplicate, no renewal | pass (-a) | 35 `already_reserved` decisions while the attack continued; no second rule; deadline unchanged |
| 05 Idle expiry | pass (-a) | Released at the original 300 s deadline |
| 06 External disappearance | pass (-a) | The rule was deleted outside the runtime; the runtime verified it absent and released the slot within the same second |
| 07 Manual remove from the dashboard control | fail (-a), pass (-b) | -a: HTTP 503 and the runtime stopped with "Firewall journal failed"; the rule stayed. Cause: the SQLite journal was opened for a single thread while the API runs the removal on a worker thread. Fixed in `6e00169`. -b: HTTP 200, rule absent, runtime kept running and confirmed a later block |
| 09 SIGTERM | not valid (-a), pass (-b) | -b: exit 130 with cleanup; the rule and the `ml_ddos_lab` table were gone |
| 10 SIGKILL and recovery | partial (-a), pass (-b) | -b: a block confirmed by the killed run survived `kill -9`; the restart kept the same block ID and deadline and released it at the original deadline |
| 08 Failed removal | partial (-a), pass (-b) | -b: with `nft` made unusable, removal returned `success: false`, state unknown, slot kept, health error. 25 ms after `nft` was restored, the retained removal completed and released the slot. A later retry with a new key returned 404 with no second change, which the owner accepted as correct |
| 11 Protected client and management | pass | 21,800/21,800 (-a) and 13,600/13,600 (-b) HTTP 2xx; only 10.10.10.30 was ever blocked |
| Block cap | not performed | Needs more than one real attacker; covered by tests with an injected transport only |

Mujtaba checked every evidence file against its SHA-256 list (312/312 for -a, 234/234 for -b). Ali compared the shared notes with #51; Drive blocked his archive downloads, so he did not check the files himself. Ayden accepted the scoped lab cases and closed #51 on December 3.

### Earlier observations (original lab, before the November 21 reset)

- **Benign monitor run, November 11:** 100 s with a synthetic model; 225/225 HTTP requests succeeded, 72 windows scored, maximum processing delay 1.44 s. Plumbing check only.
- **Trained-model live runs, November 21 (issue #48):** three benign runs with the saved Random Forest and the live dashboard API scored 70, 57 and 46 windows, and every HTTP response was 200. Ayden reproduced all 46 run-03 scores from an independent tcpdump.
- **Policy evidence ([policy-proposal.md](../policy-proposal.md)):** 61 server captures, all with 0 kernel drops. Benign and attack per-second rates overlapped (TCP SYN-only benign up to 454/s against a lowest attack of 54/s; UDP benign up to 2,356/s against 54/s), so no single rate threshold separated them. This is why the November 28 sessions were recorded before any threshold was approved.
- **Controlled-lab sessions S1–S3, November 12–13:** three ~15-minute captures with 0 tcpdump drops and sent = captured for every attack run. Windows were labelled from run logs and split by whole session (train S1, validation S2, held-out test S3). The window records survive as `lab-handoff.zip` on issue #3; the raw captures were lost in the reset. The S3 evaluation is reported in Ayden's and Ali's contributions.

## Limitations

- **One host.** All three VMs share one physical machine. Achievable rates and timing depend on that host and on its settings (Hyper-V off, `idle=poll`).
- **Inbound capture only.** The server's SYN-ACK replies are never observed, so `syn_ack_ratio` equals `syn_count` in every lab window measured ([policy-proposal.md](../policy-proposal.md), section 7). The feature was kept for version one by owner decision.
- **Capture completeness isn't proven.** tcpdump and socket counters report drops at their own capture point only. Loss upstream in the virtual network isn't measured, and neither is monitor backlog.
- **One attacker, no spoofing.** Every attack came from 10.10.10.30, so the block cap and multi-source behaviour were tested only with an injected transport.
- **Management reachability.** SSH was confirmed after each session, once NAT was back, not continuously during traffic.
- **Evidence gaps that don't change outcomes.** Three mid-run journal copies in session -b are empty because the SQLite `-wal` file was not copied. The reservation is shown by the journal dumps, API snapshots and the restart's reconciliation.
- **Server test flake.** `tests/test_http_client.py::test_concurrent_run_overlaps_bounds_work_and_preserves_results` fails intermittently on the server (1–2 failures in a full run; 48–50 of 50 passes when run alone). It is a timing test of the client tool and unrelated to the detector or firewall.
- **Unreproducible early evidence.** Raw captures from before November 21 can no longer be re-derived. Only the attached window records and reviews remain.
- **No public data.** No CIC-DDoS2019 data was accepted into training (issue #3), so nothing here supports claims about real-world traffic.

## Source and references

Code: `ddos_detector/pcap.py`, `capture.py`, `frames.py`, `normalize.py`, `aggregate.py`, `features.py`, `offline.py`, `live.py`, `monitor.py`; `tools/verify_pcap_features.py`, `tools/lab_timing_check.py`, `tools/lab_clock_check.py`, `tools/lab_session_export.py`. PRs #8, #18, #28, #31, #37, #38, #39, #54, #66 and #68 (which includes the #41 scripts and the journal fix). Issues #48, #49, #50, #51 and #74. Documents: [lab-setup.md](../lab-setup.md), [lab-policy-sessions.md](../lab-policy-sessions.md), [monitor.md](../monitor.md), [feature-contract.md](../feature-contract.md) and [policy-proposal.md](../policy-proposal.md).
