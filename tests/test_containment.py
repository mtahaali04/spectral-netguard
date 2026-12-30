"""Active IPS containment engine, virtual interceptor, and API lifecycle tests."""

from __future__ import annotations

import csv
import io
import time

import pytest

from app import create_app
from config import SYN_FLOOD_RATE_THRESHOLD
from core.containment import ContainmentEngine, ContainmentError
from core.flow_tracker import FlowTracker
from simulator.c2_beacon_sim import C2BeaconGenerator
from simulator.syn_flood_sim import SynFloodGenerator


def test_virtual_drop_suppresses_c2_packets_and_counts_intercepts():
    ce = ContainmentEngine()
    c2 = C2BeaconGenerator(
        initial_interval_sec=2.0,
        shifted_interval_sec=5.0,
        jitter_ratio=0.1,
        shift_after_sec=999.0,
        seed=11,
    )
    t0 = 1000.0
    c2.reset(t0)
    pkts = c2.generate_until(t0 + 60.0)
    assert any(p.src_ip == "10.20.4.18" for p in pkts)
    assert any(p.src_ip == "10.20.4.22" for p in pkts)

    ce.drop_ip("10.20.4.18", reason="C2 beacon drop test")
    kept = ce.filter_packets(pkts)
    removed = len(pkts) - len(kept)

    assert removed > 0
    assert all(p.src_ip != "10.20.4.18" and p.dst_ip != "10.20.4.18" for p in kept)
    assert any(p.src_ip == "10.20.4.22" for p in kept)

    state = ce.get_state()
    rule = next(r for r in state["rules"] if r["ip"] == "10.20.4.18")
    assert rule["packets_intercepted"] == removed
    assert state["stats"]["packets_dropped"] == removed

    tracker = FlowTracker()
    tracker.ingest_batch(kept)
    snaps = tracker.get_all_flow_snapshots(window_sec=60.0, end_time=t0 + 60.0)
    assert all(s["src_ip"] != "10.20.4.18" for s in snaps)
    assert any(s["src_ip"] == "10.20.4.22" for s in snaps)


def test_virtual_shape_throttles_syn_flood_below_cap():
    ce = ContainmentEngine()
    syn = SynFloodGenerator(rate_hz=26.0, seed=21)
    t0 = 2000.0
    t1 = t0 + 30.0
    syn.reset(t0)
    pkts = syn.generate_until(t1)
    assert len(pkts) > 500

    ce.shape_ip("198.51.100.77", rate_pps=5.0, burst=5, reason="SYN rate limit")
    kept = ce.filter_packets(pkts)
    shaped_count = len(pkts) - len(kept)

    assert len(kept) <= 5 * 30 + 5
    assert shaped_count == len(pkts) - len(kept)
    assert shaped_count > 0
    assert ce.get_state()["stats"]["packets_shaped"] == shaped_count

    tracker = FlowTracker()
    tracker.ingest_batch(kept)
    snaps = tracker.get_all_flow_snapshots(window_sec=30.0, end_time=t1)
    attacker = next(s for s in snaps if s["src_ip"] == "198.51.100.77")
    assert attacker["flags"]["syn_rate_active"] < SYN_FLOOD_RATE_THRESHOLD


def test_protected_allowlist_rejects_local_and_loopback():
    ce = ContainmentEngine()
    st = ce.get_state()
    protected_targets = sorted({"127.0.0.1", "::1", *st["local_ips"], *st["gateways"]})

    for safe_ip in protected_targets:
        with pytest.raises(ContainmentError) as drop_exc:
            ce.drop_ip(safe_ip)
        assert drop_exc.value.status_code == 403

        with pytest.raises(ContainmentError) as shape_exc:
            ce.shape_ip(safe_ip)
        assert shape_exc.value.status_code == 403

    ce.set_mode("armed_auto")
    res = ce.auto_contain_flow({
        "src_ip": "127.0.0.1",
        "severity": "critical",
        "classification": "C2_BEACON",
        "p_score": 92.0,
        "dominant_freq": 0.5,
    })
    assert res is None

    final_state = ce.get_state()
    assert final_state["rules"] == []
    assert any(e["action"] == "ALERT" and e["outcome"] == "rejected" for e in final_state["audit_log"])


def test_rollback_and_ttl_expiry_restore_traffic_and_audit():
    ce = ContainmentEngine()
    c2 = C2BeaconGenerator(jitter_ratio=0.05, shift_after_sec=999.0, seed=3)
    t0 = 3000.0
    c2.reset(t0)
    pkts = c2.generate_until(t0 + 20.0)
    target = "10.20.4.18"

    ce.drop_ip(target, reason="Temporary isolation")
    blocked_kept = ce.filter_packets(pkts)
    assert all(p.src_ip != target for p in blocked_kept)

    unb = ce.unblock_ip(target)
    assert unb["unblocked"] is True
    restored_kept = ce.filter_packets(pkts)
    assert any(p.src_ip == target for p in restored_kept)
    assert ce.get_audit()[0]["action"] == "UNBLOCK"

    # TTL auto-expiry
    now = time.time()
    ce.drop_ip(target, reason="Short TTL", ttl_sec=5.0)
    expired = ce.expire_rules(now=now + 6.0)
    assert expired == [target]
    assert ce.is_blocked(target) is False
    latest = ce.get_audit()[0]
    assert latest["action"] == "UNBLOCK"
    assert latest["triggered_by"] == "ttl"

    # Release-all panic reset
    ce.drop_ip("10.20.4.18")
    ce.shape_ip("198.51.100.77", rate_pps=5.0, burst=5)
    rel = ce.release_all()
    assert rel["count"] == 2
    assert ce.get_state()["rules"] == []


def test_dry_run_endpoint_and_containment_api():
    app, _socketio, runtime = create_app(testing=True)
    client = app.test_client()
    try:
        # Self-test dry-run
        test_res = client.post("/api/containment/test")
        assert test_res.status_code == 200
        body = test_res.get_json()
        assert body["result"]["ok"] is True
        assert body["result"]["target_ip"] == "198.51.100.250"
        assert body["result"]["lingering_rules"] == 0

        st = client.get("/api/containment").get_json()
        assert st["rules"] == []
        assert st["audit_log"][0]["action"] == "DRY_RUN"

        # Mode switching & validation
        assert client.post("/api/containment/mode", json={"mode": "armed_auto"}).status_code == 200
        assert client.post("/api/containment/mode", json={"mode": "bogus"}).status_code == 400
        assert client.post("/api/containment/mode", json={"mode": "semi_auto"}).status_code == 200

        # DROP / SHAPE / Rollback / Release All
        assert client.post("/api/containment/drop", json={"ip": "203.0.113.10"}).status_code == 200
        assert client.post("/api/containment/shape", json={"ip": "203.0.113.11", "rate_pps": 4}).status_code == 200
        assert client.post("/api/containment/rollback", json={"ip": "203.0.113.10"}).status_code == 200
        assert client.post("/api/containment/release_all").status_code == 200

        # Protected allowlist 403
        assert client.post("/api/containment/drop", json={"ip": "127.0.0.1"}).status_code == 403

        # CSV export
        csv_res = client.get("/api/containment/audit?format=csv")
        assert csv_res.status_code == 200
        assert "text/csv" in csv_res.mimetype
        rows = list(csv.reader(io.StringIO(csv_res.get_data(as_text=True))))
        assert len(rows) >= 2
        assert "action" in rows[0]
    finally:
        runtime.shutdown()


def test_armed_auto_contains_critical_flows_and_builds_fw_commands():
    app, _socketio, runtime = create_app(testing=True)
    client = app.test_client()
    try:
        assert client.post("/api/containment/mode", json={"mode": "armed_auto"}).status_code == 200
        start_res = client.post("/api/sim/start", json={"scenario": "combined", "prewarm_sec": 60.0})
        assert start_res.status_code == 200

        # Two telemetry passes so all critical flows are evaluated and contained
        frame = client.get("/api/telemetry").get_json()
        frame = client.get("/api/telemetry").get_json()

        critical_flows = [f for f in frame["flows"] if f["severity"] == "critical"]
        assert critical_flows, "Expected at least one critical flow in combined scenario"
        for f in critical_flows:
            assert f["containment_action"] is not None

        rules_by_ip = {r["ip"]: r for r in frame["containment"]["rules"]}
        assert "198.51.100.77" in rules_by_ip
        syn_rule = rules_by_ip["198.51.100.77"]
        assert syn_rule["action"] == "SHAPE"
        assert syn_rule["triggered_by"] == "auto"
        assert syn_rule["ttl_remaining"] is not None and syn_rule["ttl_remaining"] > 0

        # Command builder checks (nftables + iptables fallback)
        ce_nft = ContainmentEngine(firewall_backend="nftables")
        nft_drop = " ".join(ce_nft._build_fw_commands("DROP", "add", "203.0.113.9", "nftables")[0])
        nft_shape = " ".join(ce_nft._build_fw_commands("SHAPE", "add", "203.0.113.9", "nftables")[0])
        assert "blocked_ips" in nft_drop
        assert "limit rate over" in nft_shape

        ce_ipt = ContainmentEngine(firewall_backend="iptables")
        ipt_drop = " ".join(ce_ipt._build_fw_commands("DROP", "add", "203.0.113.9", "iptables")[0])
        assert "-j DROP" in ipt_drop
    finally:
        runtime.shutdown()


def test_policy_changes_log_as_system_and_allowlist_split():
    app, _socketio, runtime = create_app(testing=True)
    client = app.test_client()
    try:
        assert client.post("/api/containment/mode", json={"mode": "armed_auto"}).status_code == 200
        assert client.post("/api/containment/settings", json={"auto_ttl_sec": 60, "shape_rate_pps": 7}).status_code == 200

        sys_res = client.get("/api/containment/audit?action=SYSTEM")
        assert sys_res.status_code == 200
        entries = sys_res.get_json()["entries"]
        assert len(entries) >= 2
        assert all(e["action"] == "SYSTEM" for e in entries)
        assert all(e["outcome"] == "policy" for e in entries)

        # Routine policy changes must NOT pollute ALERT logs
        alert_entries = client.get("/api/containment/audit?action=ALERT").get_json()["entries"]
        assert not any("Containment mode" in e["reason"] or "Policy updated" in e["reason"] for e in alert_entries)

        # Privacy-safe allowlist split
        st = client.get("/api/containment").get_json()
        assert "127.0.0.1" in st["standard_allowlist"]
        assert "127.0.0.0/8" in st["standard_allowlist"]
        assert "127.0.0.1" not in st["host_interfaces"]
        assert "::1" not in st["host_interfaces"]
        assert set(st["standard_allowlist"]) | set(st["host_interfaces"]) == set(st["allowlist"])
    finally:
        runtime.shutdown()
