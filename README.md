<a id="readme-top"></a>

<p align="center">
  <img src="docs/assets/readme-banner.svg" alt="ML-DDoS-Detector — network traffic, ML detection and measured response. Twelve features, one-second windows, four dashboard views." width="100%">
</p>

<p align="center">
  <strong>Machine learning for SYN and UDP flood detection in an isolated Linux lab.</strong><br>
  Shared packet processing, traceable model predictions and a local glass dashboard.
</p>

<p align="center">
  <a href="https://github.com/aydsman/ML-DDoS-Detector/actions/workflows/ci.yml"><img src="https://github.com/aydsman/ML-DDoS-Detector/actions/workflows/ci.yml/badge.svg?branch=development" alt="Development branch CI"></a>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&amp;logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/status-in_development-C69B75" alt="Status: in development">
  <img src="https://img.shields.io/badge/default_mode-monitor_only-508A83" alt="Default mode: monitor only">
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &nbsp;·&nbsp;
  <a href="#dashboard">Dashboard</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#project-status">Project status</a> &nbsp;·&nbsp;
  <a href="#documentation">Documentation</a> &nbsp;·&nbsp;
  <a href="https://trello.com/b/7nOJyLqY/ml-ddos-detector">Team board</a>
</p>

---

## The project

> **Team: finish-first workflow is active.** Read [the fixed finish checklist](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/finish-plan.md) and [team announcement #74](https://github.com/aydsman/ML-DDoS-Detector/issues/74). One integration PR (#68), one final acceptance round, and no optional cleanup blocking completion.

ML-DDoS-Detector studies how a protected server can observe inbound traffic,
identify suspicious aggregate activity and request temporary, scoped firewall
blocks when separate source-policy conditions are satisfied. The lab contains
a protected Linux server, a legitimate HTTP client and a controlled SYN/UDP
traffic simulator.

| Observe | Detect | Verify |
| --- | --- | --- |
| Parse inbound IPv4 traffic into shared one-second windows and twelve features. | Score windows with a saved Random Forest; compare against a scaled MLP and a simple rate rule. | Keep model evidence, source attribution, firewall confirmations and data freshness distinct. |

**Active work is on [`development`](https://github.com/aydsman/ML-DDoS-Detector/tree/development).**
`main` receives reviewed milestone promotions. The current monitor/API path is
monitor-only; automatic policy approval and integrated Linux acceptance remain
open. This repository is a controlled-lab research prototype.

## Dashboard

<p align="center">
  <img src="docs/assets/dashboard-preview.jpg" alt="Dashboard Overview with the sunset skyline, translucent panels, compact sidebar, system health and packet/byte rate charts. The screen is explicitly labelled sample data and mock mode." width="100%">
</p>

<p align="center"><sub>Actual dashboard capture · fabricated sample scenario · the displayed health, detections and blocks illustrate the interface.</sub></p>

| View | What it shows |
| --- | --- |
| **Overview** | System health and the latest aggregate inbound traffic. |
| **Traffic** | Packet and byte rates, timestamps, graph inspection and exact-value tables. |
| **Detections** | Aggregate predictions and available source-attribution evidence. |
| **Blocks** | Firewall-confirmed records and their recorded timing. Historical records retain their provenance. |

The UI identifies mock, synthetic, recorded and live input. Loading, empty,
measured-zero, unavailable, stale and failed-request states remain distinct.
Missing intervals stay missing; a historical block does not establish current
protection. The frontend uses plain HTML/CSS/JavaScript, local Manrope fonts
and native SVG charts, with no frontend build step.

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Legitimate client and controlled simulator feed a protected server. Live capture or PCAP passes through shared one-second, twelve-feature extraction and aggregate model scoring into audit records, FastAPI and the four-view dashboard. Source diagnostics and model decisions also gate a separate source policy; automatic requests to the scoped firewall remain pending acceptance. Confirmed firewall state feeds the audit store." width="100%">
</p>

Offline replay and live capture share the same normalization, windowing and
feature arithmetic. Model scores describe an aggregate window; separate
source rules govern attribution and enforcement. The dotted automatic path
still requires accepted settings and real lab verification. See
[the design](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/design.md) and [API contract](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/api-contract.md).

## Project status

Development checkpoint: **December 1, 2026**. Test results and lab acceptance apply to their
recorded revisions and scopes.

| Component | Current position |
| --- | --- |
| Packet processing | Implemented shared PCAP/live pipeline and twelve-feature contract, with parity checks. |
| Models | Saved Random Forest, scaled MLP and rate-rule comparison; controlled-lab S2 validation recorded. |
| Monitor + API | Benign trained-model live integration accepted at its recorded revision; replay and audit-log inputs supported. |
| Dashboard | Four views, sample/API sources, exact values, provenance and failure-state handling implemented. |
| Manual firewall lifecycle | Scoped nftables operations have revision-specific lab evidence. |
| Automatic mitigation | Runner in [draft #47](https://github.com/aydsman/ML-DDoS-Detector/pull/47); settings review [#50](https://github.com/aydsman/ML-DDoS-Detector/issues/50), Linux acceptance [#51](https://github.com/aydsman/ML-DDoS-Detector/issues/51) and control integration [#68](https://github.com/aydsman/ML-DDoS-Detector/pull/68) remain pending. |
| Final evaluation | Fixed candidate choice recorded; actual freeze, one shared S3 evaluation and independent results review remain gated by [#65](https://github.com/aydsman/ML-DDoS-Detector/issues/65). |
| Final delivery | Team-authored report, actual presentation rehearsal and final release/package acceptance remain open. |

### Evaluation scope

The recorded comparison uses **550 eligible S2 validation windows** from the
controlled lab: 300 benign and 250 attack. These are validation findings;
original held-out S3 has no approved final result reported here.

| Method | Threshold | TN | FP | FN | TP | Validation F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Random Forest | score ≥0.5 | 300 | 0 | 0 | 250 | 1.0000 |
| StandardScaler + MLP | score ≥0.5 | 300 | 0 | 0 | 250 | 1.0000 |
| Aggregate rate rule | >42 packets/s | 296 | 4 | 0 | 250 | 0.9921 |

TN/TP are correctly classified benign/attack windows; FP/FN are false alarms
and missed attack windows.

The learned models' equal S2 scores do not establish broader generalization.
The primary choice retains the exercised Random Forest path; the MLP and rate
rule remain fixed comparisons. The rate classifier's cutoff is separate from
source-blocking thresholds. See [comparison and timing methods](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/model-comparison.md)
and [the final-evaluation protocol](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/week5-evaluation-plan.md).

Original classifier-session raw captures were lost; reviewed exports and
identifiable model artifacts survive. New policy-calibration/validation sessions
are separate recordings. Their raw packet and attack-load monitor evidence was
owner-recounted in [#66](https://github.com/aydsman/ML-DDoS-Detector/pull/66), with
independent review still pending. Current ML findings use controlled-lab data;
public CIC dataset acceptance remains open in [#3](https://github.com/aydsman/ML-DDoS-Detector/issues/3).

## Quick start

**You need Git and Python 3.12.** The local sample dashboard and synthetic replay
need no VM. Live packet capture and firewall experiments require the isolated
Linux lab. Each machine has its own virtual environment.

```sh
git clone --branch development https://github.com/aydsman/ML-DDoS-Detector.git
cd ML-DDoS-Detector
```

<details open>
<summary><strong>Windows · PowerShell</strong></summary>

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m http.server 8000 --bind 127.0.0.1
```

If `.venv` already exists, use its interpreter directly. If the launcher cannot
find Python 3.12, inspect `py -0p` and use the matching installed interpreter;
for a uv-managed 3.12.15 installation, the launcher form is
`py -V:Astral/CPython3.12.15 -m venv .venv`. In VS Code, select
`.venv/Scripts/python.exe` with **Python: Select Interpreter**.

</details>

<details>
<summary><strong>Linux · shell</strong></summary>

```sh
python3.12 -m venv .venv
./.venv/bin/python --version
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python -m http.server 8000 --bind 127.0.0.1
```

Select `.venv/bin/python` in VS Code. Python 3.12 venv support must be installed.

Ubuntu 26.04, which the lab VMs run, has no `python3.12`, so the first command
fails with `command not found`. Use [uv](https://docs.astral.sh/uv/) instead, as
in [the lab setup](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/lab-setup.md#detector-runtime-on-the-server):

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements.txt
uv pip check --python .venv/bin/python
```

</details>

Open **[the local sample dashboard](http://127.0.0.1:8000/frontend/)**.
Keep the server running while viewing it; **Ctrl+C** stops it. This address
works on the computer running the server. The sample loads fabricated data and
starts no capture, model inference or firewall action.

### Try the backend

From another terminal, using the same environment:

```powershell
.\.venv\Scripts\python.exe -m uvicorn ddos_detector.api:app --host 127.0.0.1 --port 8002
```

On Linux, replace the executable with `./.venv/bin/python`. Open
**[the API-backed dashboard](http://127.0.0.1:8002/frontend/?source=api)**.
This starts an **empty store**; it does not start capture. To supply model-scored
records, follow the
[portable synthetic replay](https://github.com/aydsman/ML-DDoS-Detector/blob/174698b87513525c9611c8dd7d05a6cb31359484/docs/w6-demo-runbook.md#a1-deterministic-replay),
[monitor guide](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/monitor.md) or [API producer instructions](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/api-contract.md).

For saved team models, install the trusted handoff's `model-requirements.txt`
and verify artifact hashes. General development dependencies are unpinned;
a fresh install alone does not establish compatibility with an existing model.

## Verification

Run from the repository root:

```powershell
# Python suite — Windows
.\.venv\Scripts\python.exe -m pytest -q
```

```sh
# Python suite — Linux
./.venv/bin/python -m pytest -q

# Frontend checks — either platform, with Node.js installed
node --test tests/frontend-api.mjs tests/frontend-validation.mjs tests/frontend-status.mjs tests/frontend-graphs.mjs tests/frontend-refresh.mjs
```

[GitHub Actions](https://github.com/aydsman/ML-DDoS-Detector/actions/workflows/ci.yml)
checks dependency consistency and runs the Python suite on pushes to
`development`/`main` and PRs targeting them. Frontend checks run separately.
Lab/platform-dependent skips remain explicit. Passing software tests does not
establish traffic-delivery accuracy, unseen model performance or mitigation
benefit. CI does not deploy or automatically merge the project.

## Technology

| Layer | Tools |
| --- | --- |
| Runtime and ML | Python 3.12 · NumPy · pandas · scikit-learn · joblib |
| Packet processing | Shared Python extractor · Linux AF_PACKET · PCAP · Scapy/tshark verification |
| Backend | FastAPI · Uvicorn · bounded in-memory dashboard store · JSONL audit records |
| Frontend | HTML · CSS · JavaScript · native SVG charts · local Manrope |
| Lab and enforcement | Ubuntu Linux · VirtualBox · internal lab network · nftables |
| Quality and collaboration | pytest · Node.js tests · GitHub Actions · GitHub Issues · Trello |

## Documentation

| Start here to… | Guide |
| --- | --- |
| Understand the system | [Design](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/design.md) · [API contract](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/api-contract.md) · [Feature contract](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/feature-contract.md) |
| Build or check the lab | [Lab setup](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/lab-setup.md) · [Traffic scenarios](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/scenarios.md) · [HTTP client](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/http-client.md) |
| Train or inspect models | [Training](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/training.md) · [Accepted lab baseline](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/week2-pilot-baseline.md) · [Model comparison](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/model-comparison.md) |
| Run the monitor or dashboard | [Monitor and transfer](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/monitor.md) · [Frontend guide](https://github.com/aydsman/ML-DDoS-Detector/blob/development/frontend/README.md) |
| Review evidence and policy | [Policy design](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/policy-proposal.md) · [Measurement definitions](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/measurement-formats.md) · [QA plan](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/test-plan.md) |
| Finish the project | [Remaining team actions](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/remaining-team-actions.md) · [Evaluation plan](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/week5-evaluation-plan.md) · [Rehearsal preparation](https://github.com/aydsman/ML-DDoS-Detector/blob/development/docs/demo-rehearsal.md) |

<details>
<summary><strong>Repository map</strong></summary>

```text
ddos_detector/       Shared capture, features, models, monitor, API and firewall code
frontend/            Dashboard and local visual assets
tests/               Python and frontend checks; small synthetic fixtures
tools/               Data preparation, comparisons, benchmarks and review helpers
scripts/             Monitor start/stop scripts for the lab server (docs/monitor.md)
deploy/              Example monitor settings file (monitor.env.example)
docs/                Contracts, lab guides, bounded evidence and contributor notes
AGENTS.md            Owner-approved completion instructions for coding assistants
.github/workflows/   Continuous integration
data/                Private local datasets and captures — ignored by Git
results/             Generated models, run logs and evaluations — ignored by Git
```

Core paths: `frames.py` → `normalize.py` → `aggregate.py` → `features.py`;
`training.py` / `training_data.py` handle saved models; `monitor.py` produces
scored records; `api.py` serves dashboard state; `firewall*.py` handles the
scoped manual lifecycle. `docs/feature-contract.json` records feature order and
`docs/api-examples.json` provides the fabricated dashboard fixture.

`AGENTS.md` and `CLAUDE.md` record coding-assistant conventions; `.python-version` selects
the shared Python minor version. Automatic enforcement code currently lives
on the separately reviewed #47 branch.

</details>

## Team

| Member | Role | Focus |
| --- | --- | --- |
| **Ayden** | Lead Architect & ML Server Engineer | Architecture, training, inference, source policy and backend API |
| **Aadi** | Documentation & Frontend Engineer | Dashboard, documentation, report coordination and presentation materials |
| **Mujtaba** | Client & Mitigation Engineer | Legitimate/controlled attack traffic, enforcement, expiry and cleanup |
| **Ali** | QA & Performance Engineer | Tests, ground truth, measurements, charts and independent result review |
| **Vince** | Infrastructure & Integration Engineer | Linux VM network, capture, shared extraction and deployment integration |

Each member authors their own final report contribution; Aadi coordinates
assembly. The final course report is team-written. Repository review notes and
generated reference drafts are not the submitted report.

## Contributing

```text
task branch → reviewed PR → development → tested milestone PR → main
```

Pull the latest `development`, use a short task branch, and open a PR back to
`development`. A teammate reviews the changes and CI must pass. Promote a
weekly milestone only when its required PRs and combined checks are complete;
a calendar date alone does not trigger promotion or deployment. Keep both
permanent branches. See [the agreed workflow](https://github.com/aydsman/ML-DDoS-Detector/issues/14).

Tasks move through **Backlog → Ready → In progress → Review/testing → Done**
on [Trello](https://trello.com/b/7nOJyLqY/ml-ddos-detector). Use
[GitHub Issues](https://github.com/aydsman/ML-DDoS-Detector/issues) for technical
decisions, defects and verifiable acceptance evidence.

## Lab scope and data

Traffic generation and firewall experiments belong only on the isolated project
network. The management interface is outside capture/block scope. Raw PCAPs,
datasets, model packages, VM images, full run logs and group-sharing Word files
stay in the private handoff or ignored local directories. Commit code, bounded
review records and non-sensitive documentation assets.

---

<p align="center">
  <strong>COMP-3670 · ML-DDoS-Detector</strong><br>
  <sub>Shared measurements. Traceable decisions. Explicit limitations.</sub><br><br>
  <a href="#readme-top">Back to top ↑</a>
</p>
