# ML-DDoS Detector: defensive source snapshot

This release candidate contains the detector, packet-window feature extraction, model training and scoring, defensive firewall integration, dashboard, and selected regression tests. It excludes executable traffic-generation tooling, legacy lab instructions, private models, lab captures, and reports. The two small PCAP fixtures under tests contain synthetic data for offline parsing tests; the tests do not transmit them.

Source: the team's development revision `6a3357d3f4958bff11283729a6998cd6509a1ab9`. The original development branch and team commit history are unchanged. See the [defensive release handoff](docs/defensive-release-handoff.md) for the tested revisions and what was verified.

## Run locally

Use Python 3.12. From the snapshot root:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
python -m uvicorn ddos_detector.api:app --host 127.0.0.1 --port 8002
```

Open [the dashboard](http://127.0.0.1:8002/frontend/). The default dashboard displays synthetic demo data. To see the local API state, use [API mode](http://127.0.0.1:8002/frontend/?source=api). Starting this API alone creates an empty store; it does not capture traffic or change firewall rules. Production capture and enforcement are not part of the quick start. The committed policy defaults are monitor-only.

## Run the included tests

```sh
python -m pytest -q
node --test tests/frontend-*.mjs
```

The original dependency pins are retained. A test with different package versions is not evidence that a previously saved model will load with those versions.
