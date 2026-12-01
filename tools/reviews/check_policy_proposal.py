"""Offline owner check; requires the separately reviewed #47 policy code on PYTHONPATH.

Reads only the already reviewed policy-session exports. Never loads a model,
opens classifier S3, or constructs a real firewall transport.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path

from ddos_detector.aggregate import SourceCount, WindowRecord
from ddos_detector.config import FEATURE_NAMES
from ddos_detector.enforcement import Enforcement, PolicySettings, SourcePolicy
from ddos_detector.firewall import FirewallAdapter, FirewallScope
from ddos_detector.firewall_contract import RuleState


class MemoryRules:
    def __init__(self):
        self.rules = set()
        self.installs = []

    def apply(self, request, scope):
        self.rules.add(request.block_id)
        self.installs.append(request)

    def verify(self, request, scope):
        return RuleState.INSTALLED if request.block_id in self.rules else RuleState.ABSENT

    def remove(self, request, scope):
        self.rules.discard(request.block_id)

    def cleanup_empty_table(self):
        assert not self.rules


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions", type=Path, required=True)
    parser.add_argument("--proposal", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    proposal = read(args.proposal)
    values = proposal["proposed_values"]
    assert proposal["automatic_enforcement_approved"] is False
    assert proposal["runtime_configuration"] is False
    try:
        PolicySettings.from_document(proposal)
    except ValueError:
        pass
    else:
        raise AssertionError("Review wrapper unexpectedly accepted as runtime config")
    settings = PolicySettings(tuple(sorted(values["packet_rate_thresholds"].items())),
                              values["syn_rate_threshold"], values["min_share"],
                              values["required_consecutive_windows"], values["block_seconds"],
                              max_window_age_seconds=values["max_window_age_seconds"])
    scope = FirewallScope("enp0s8", "10.10.10.10", ("10.0.2.0/24",), False)
    try:
        settings.require_automatic(scope)
    except ValueError:
        pass
    else:
        raise AssertionError("Unapproved settings unexpectedly enable automatic mode")
    result = {"checked_on": "2026-12-01", "kind": "owner_offline_proposal_check",
              "policy_code_revision": proposal["policy_code_revision"],
              "proposal_lf_sha256": hashlib.sha256(args.proposal.read_text(encoding="utf-8").replace("\r\n", "\n").encode()).hexdigest(),
              "original_s3_accessed": False, "models_loaded_or_fitted": False,
              "real_firewall_accessed": False, "automatic_enforcement_approved": False,
              "wrapper_rejected_as_runtime_config": True, "unapproved_scope_rejected": True,
              "sessions": []}
    for root in sorted(args.sessions.iterdir()):
        if not root.is_dir():
            continue
        manifest = read(root / "export/manifest.json")
        path = root / "export/windows.jsonl"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest["windows_sha256"]
        policy = SourcePolicy(settings, scope)
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        qualified = []
        sources = set()
        for row in rows:
            counts = tuple(SourceCount(r["src"], r["proto"], r["packets"], r["syn_only"])
                           for r in row["source_counts"])
            start = row["window_start"]
            record = WindowRecord(start, start + 1, tuple(row["features"][n] for n in FEATURE_NAMES),
                                  row["packet_count"], capped=row["capped"], source_counts=counts)
            # Excluded/ambiguous windows reset the streak; never join across them.
            event = {"window_start": start, "window_end": start + 1,
                     "packet_count": row["packet_count"], "scored": row["eligible_for_policy"],
                     "predicted_attack": row["score"]["predicted_attack"]}
            for candidate in policy.evaluate(event, record):
                if candidate["eligible"]:
                    assert not scope.is_protected(candidate["source_ip"])
                    assert row["label"] == "attack", "Unexpected benign/unknown eligibility"
                    qualified.append(start)
                    sources.add(candidate["source_ip"])
        incidents = []
        for run in manifest["attack_runs"]:
            matches = [start for start in qualified
                       if run["start_server_epoch"] <= start and start + 1 <= run["stop_server_epoch"]]
            incidents.append({"run_id": run["run_id"], "protocol": run["protocol"],
                              "qualified": bool(matches)})
        result["sessions"].append({"session_id": root.name, "windows_checked": len(rows),
                                   "export_sha256": manifest["windows_sha256"],
                                   "eligible_source_windows": len(qualified), "sources": sorted(sources),
                                   "protected_source_eligibilities": 0,
                                   "non_attack_label_eligibilities": 0, "incidents": incidents})

    # Synthetic freshness/expiry exercise, confined to an in-memory transport.
    # The reference/scope below are test fixtures, never live approval.
    from dataclasses import replace
    fixture_settings = replace(settings, review_ref="IN-MEMORY SIMULATION ONLY")
    fixture_scope = replace(scope, verified=True)
    now = [datetime.fromtimestamp(101.2, timezone.utc)]
    transport, events = MemoryRules(), []
    adapter = FirewallAdapter(transport, fixture_scope, max_blocks=values["max_active_blocks"], clock=lambda: now[0])
    controller = Enforcement(SourcePolicy(fixture_settings, fixture_scope), events.append,
                             mode="automatic", adapter=adapter)

    def handle(start, age):
        now[0] = datetime.fromtimestamp(start + 1 + age, timezone.utc)
        record = WindowRecord(start, start + 1, (0,) * len(FEATURE_NAMES), 360,
                              source_counts=(SourceCount("10.10.10.30", "tcp", 320, 160),
                                             SourceCount("10.10.10.20", "tcp", 40)))
        controller.handle({"window_start": start, "window_end": start + 1,
                           "packet_count": 360, "scored": True, "predicted_attack": True}, record)

    for start in (100, 101):
        handle(start, 1.1)
    handle(102, 2.001)
    assert not transport.installs and events[-1]["reason"] == "stale_or_future_window"
    for start in (103, 104):
        handle(start, 1.1)
    assert not transport.installs
    handle(105, -0.01)
    assert not transport.installs and events[-1]["reason"] == "stale_or_future_window"
    for start in (106, 107, 108, 109):
        handle(start, 1.1)
    assert len(transport.installs) == 1
    block, = adapter.confirmed_blocks
    assert block.expires_at - block.blocked_at == timedelta(seconds=300)
    now[0] = block.expires_at
    controller.tick()
    assert adapter.reserved_count == 0 and not transport.rules
    result["in_memory_simulation"] = {"stale_window_rejected_and_streak_reset": True,
                                      "future_window_rejected_and_streak_reset": True,
                                      "third_valid_window_installs_once": True,
                                      "repeat_does_not_renew": True,
                                      "confirmed_300s_expiry": True,
                                      "real_requests_or_rules": 0}
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"sessions": result["sessions"], "in_memory_simulation": result["in_memory_simulation"]}))


if __name__ == "__main__":
    main()
