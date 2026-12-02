# Setup and user guide

December 1 review draft. This guide describes the current monitor-only dashboard and the portable synthetic fallback. Course formatting and final release revision await confirmation. Firewall controls are not supported by the HTTP API.

## Choose the correct operating mode

| Mode | What it establishes | Prerequisites |
| --- | --- | --- |
| Mock | UI examples and error-state demonstrations | Python static server |
| Synthetic replay A1 | Parsing, inference, audit and API wiring | Python 3.12 and repository dependencies |
| Recorded audit | Viewing a completed run as historical | Trusted terminated monitor JSONL |
| Live monitor A2 | Observed lab windows and predictions | Verified Linux lab, interface, trusted compatible model |

None of these modes demonstrates automatic firewall mitigation. Use the separate reviewed firewall procedure only with its actual owners and approvals.

## Install and verify

From a clean checkout of the agreed review/release branch, create a Python 3.12 venv. Record `git rev-parse HEAD` and interpreter/version output in the run evidence. Do not replace a teammate's uncommitted work.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/frontend-*.mjs
```

On Linux with Python 3.12 already installed, create the venv with `python3.12`
and use `./.venv/bin/python` for installation and execution. The Ubuntu 26.04
lab image does not supply that executable by default; use the documented uv
alternative instead:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt
uv pip check --python .venv/bin/python
```

Node is needed for frontend tests, not for viewing the dashboard. Generic
requirements are not a guarantee of saved-model compatibility. Install the
trusted handoff's pinned `model-requirements.txt` into the same interpreter,
following [monitor setup](monitor.md#trained-model-transfer) and correction
[#62](https://github.com/aydsman/ML-DDoS-Detector/pull/62). For a uv venv without
pip, supply both requirements files to `uv pip install --python .venv/bin/python`.
Keep raw captures/models and generated output outside Git.

## Portable synthetic demonstration

Follow [A1 in the verified demo runbook](https://github.com/aydsman/ML-DDoS-Detector/blob/174698b87513525c9611c8dd7d05a6cb31359484/docs/w6-demo-runbook.md#a1-deterministic-replay). It creates synthetic training input and a separate synthetic model, replays the fixed repository fixture, and serves the completed audit. Use a new output directory and log for each run; do not overwrite retained evidence or use original S3.

Then open `http://127.0.0.1:8002/frontend/?source=api`. The server must remain running while the browser is used. Each teammate runs their own server; another person's localhost is not a shareable URL. Stop the foreground server with Ctrl+C. A1 must be labelled synthetic and historical, including in screenshots and narration.

## Dashboard operation

- Overview: capture/model/firewall status and aggregate traffic. Current API response time is not proof of fresh capture.
- Traffic: packets/s and IP bytes/s on separate scales. Inspect actual recorded points; missing intervals are gaps. Null means unavailable, zero means measured silence.
- Detections: aggregate model score and model identity. Aggregate source is Unknown source; separate source-rule evidence is not source-model confidence.
- Blocks: confirmed records only. Historical records or elapsed deadlines do not establish current installed rules or successful removal.
- Data source: Mock examples for presentation-only scenarios; Backend API for real endpoint responses. Source switches clear the previous source's records. API refresh is sequential with timeout; a failed candidate retains the last successful snapshot with a stale warning.

## Live and recorded runs

Use [live API operation](monitor.md#live-capture-with-the-dashboard) on the verified Linux server. Confirm topology with Vince first: protected `10.10.10.10`, legitimate client `10.10.10.20`, simulator `10.10.10.30`, lab `enp0s8`; management/NAT is separate. Use the trusted model and a new log. Saved audits use `./.venv/bin/python -m ddos_detector.api --audit-log PATH --port 8002` on Linux, or `.\.venv\Scripts\python.exe` with the same arguments on Windows, and remain recorded/historical. Activation is not assumed.

No lab activity is performed by this guide. A2/live results and enforcement segment B need owner acceptance; follow [the tested runbook](https://github.com/aydsman/ML-DDoS-Detector/blob/174698b87513525c9611c8dd7d05a6cb31359484/docs/w6-demo-runbook.md) and [release checklist](final-handoff-checklist.md).

## Troubleshooting

| Symptom | Response |
| --- | --- |
| Connection refused | Start the matching server and check its port. Keep the process running. |
| Static-server API 404 | Use the backend API process for API mode; a Python static server only serves mock files. |
| Empty initial API | No finalized window has arrived. Do not call it healthy zero traffic. |
| Stale/unavailable | Keep the warning visible. Check producer/log/interface with its owner; do not relabel history as current. |
| Model load failure | Verify trusted hashes and exact handoff dependency versions. Never load an untrusted pickle/joblib. |
| No blocks | Expected for monitor-only API. This does not prove protection or absence of an incident. |
| Expiry uncertainty | Inspect adapter observations with the owner. Deadline passage is not verified rule removal. |

## Review and submission

Capture screenshots with mode, revision and scope labelled. Use mock examples to illustrate UI, never as experiment results. Obtain technical review, actual rubric, final-build regression, numerical audit, rehearsal and backup recording before claiming submission readiness. See [backend support request](aadi-backend-support.md).
