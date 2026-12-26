"""Tests for 5-tuple flow tracking, P-Score discrimination, SYN flood detection, DBSCAN, and containment."""

from __future__ import annotations

import pytest

from core.capture import PacketEvent, TCP_ACK, TCP_PSH, TCP_SYN
from core.containment import ContainmentEngine, ContainmentError
from core.dsp_engine import DSPConfig, analyze_signal
from core.flow_tracker import FlowTracker, resample_series
from core.scorer import cluster_flows, score_flow
from simulator.c2_beacon_sim import C2BeaconGenerator
from simulator.normal_traffic import NormalTrafficGenerator
from simulator.syn_flood_sim import SynFloodGenerator


def _eval_flow(tracker: FlowTracker, flow_id: str, end_time: float, window_sec: float = 60.0):
    snap = tracker.get_flow_snapshot(flow_id, window_sec=window_sec, end_time=end_time)
    assert snap is not None
    cfg = DSPConfig(fs=10.0, window_sec=window_sec, spectrum_method="welch")
    _, sig = resample_series(snap["timestamps"], snap["sizes"], fs=cfg.fs, window_sec=window_sec, end_time=end_time)
    dsp = analyze_signal(sig, fs=cfg.fs, event_times=snap["timestamps"], event_values=snap["sizes"], config=cfg, include_stft=False)
    sc = score_flow(snap, dsp)
    merged = {
        **snap,
        "dominant_freq": dsp["dominant_freq"],
        "spectral_entropy": dsp["spectral_entropy"],
        **sc,
    }
    return merged


def test_syn_flood_detection_and_flag_ratios():
    tracker = FlowTracker()
    start = 1000.0
    end = start + 20.0
    gen = SynFloodGenerator(src_ip="198.51.100.77", dst_ip="10.20.0.10", dst_port=80, rate_hz=30.0, seed=11)
    gen.reset(start)
    tracker.ingest_batch(gen.generate_until(end))

    # Add normal handshake flow for contrast
    tracker.ingest(PacketEvent(start + 1.0, "10.20.4.12", "93.184.216.34", 51000, 443, "TCP", 74, TCP_SYN, "sim"))
    tracker.ingest(PacketEvent(start + 1.02, "93.184.216.34", "10.20.4.12", 443, 51000, "TCP", 74, TCP_SYN | TCP_ACK, "sim"))
    tracker.ingest(PacketEvent(start + 1.04, "10.20.4.12", "93.184.216.34", 51000, 443, "TCP", 120, TCP_ACK, "sim"))

    flood = _eval_flow(tracker, "198.51.100.77->10.20.0.10:80/TCP", end_time=end, window_sec=30.0)
    assert flood["is_syn_flood"] is True
    assert flood["classification"] == "DDOS_SYN_FLOOD"
    assert flood["flags"]["syn_ack_ratio"] > 4.0
    assert flood["unique_src_ports"] > 20

    normal = _eval_flow(tracker, "10.20.4.12->93.184.216.34:443/TCP", end_time=end, window_sec=30.0)
    assert normal["is_syn_flood"] is False
    assert normal["flags"]["syn_ack_ratio"] <= 1.5


def test_jittered_c2_beacon_beats_poisson_human_traffic():
    tracker = FlowTracker()
    start = 2000.0
    end = start + 60.0

    # Poisson human-like traffic
    norm = NormalTrafficGenerator(rate_hz=3.5, seed=99)
    norm.reset(start)
    tracker.ingest_batch(norm.generate_until(end))

    # Jittered C2 beacon (25% jitter, 2.0s interval -> 0.5 Hz)
    c2 = C2BeaconGenerator(
        initial_interval_sec=2.0,
        shifted_interval_sec=5.0,
        jitter_ratio=0.25,
        shift_after_sec=120.0,
        seed=42,
    )
    c2.reset(start)
    tracker.ingest_batch(c2.generate_until(end))

    beacon_1 = _eval_flow(tracker, "10.20.4.18->185.220.101.42:443/TCP", end_time=end, window_sec=60.0)
    beacon_2 = _eval_flow(tracker, "10.20.4.22->185.220.101.42:443/TCP", end_time=end, window_sec=60.0)
    assert beacon_1["p_score"] >= 65.0
    assert beacon_2["p_score"] >= 65.0
    assert beacon_1["classification"] in ("C2_BEACON", "BEACON_SUSPECT")

    normal_scores = []
    for snap in tracker.get_all_flow_snapshots(window_sec=60.0, end_time=end):
        if snap["dst_ip"] == "185.220.101.42":
            continue
        if snap["packet_count"] >= 6:
            ev = _eval_flow(tracker, snap["flow_id"], end_time=end, window_sec=60.0)
            normal_scores.append(ev["p_score"])

    assert normal_scores
    assert max(normal_scores) < 50.0
    assert (beacon_1["p_score"] - max(normal_scores)) >= 20.0

    # Verify DBSCAN clusters the two correlated beacons together
    all_scored = [beacon_1, beacon_2] + [
        _eval_flow(tracker, s["flow_id"], end_time=end, window_sec=60.0)
        for s in tracker.get_all_flow_snapshots(window_sec=60.0, end_time=end)
        if s["dst_ip"] != "185.220.101.42" and s["packet_count"] >= 6
    ]
    clusters = cluster_flows(all_scored, eps=0.85, min_samples=2)
    assert beacon_1["cluster_id"] >= 0
    assert beacon_1["cluster_id"] == beacon_2["cluster_id"]
    assert any(c["cluster_id"] == beacon_1["cluster_id"] and c["count"] >= 2 for c in clusters)


def test_containment_safety_whitelist_and_dry_run():
    ce = ContainmentEngine()
    assert ce.dry_run is True  # Windows / non-root fallback

    # Valid external attacker IP succeeds in dry-run
    rec = ce.block_ip("198.51.100.77", reason="SYN flood test")
    assert rec["ip"] == "198.51.100.77"
    assert ce.is_blocked("198.51.100.77") is True

    # Unblock succeeds
    unb = ce.unblock_ip("198.51.100.77")
    assert unb["unblocked"] is True
    assert ce.is_blocked("198.51.100.77") is False

    # Whitelisted loopback addresses must be rejected (403)
    for safe_ip in ("127.0.0.1", "::1", "224.0.0.1"):
        with pytest.raises(ContainmentError) as exc:
            ce.block_ip(safe_ip)
        assert exc.value.status_code == 403

    # Invalid IP rejected (400)
    with pytest.raises(ContainmentError) as exc:
        ce.block_ip("not-an-ip")
    assert exc.value.status_code == 400


def test_c2_manual_shift_changes_interval():
    c2 = C2BeaconGenerator(initial_interval_sec=2.0, shifted_interval_sec=5.0, jitter_ratio=0.25, shift_after_sec=999.0, seed=5)
    c2.reset(100.0)
    assert abs(c2.current_interval_sec - 2.0) < 1e-6
    new_interval = c2.trigger_shift()
    assert abs(new_interval - 5.0) < 1e-6
    assert c2.shifted is True


def test_slow_30s_beacon_detected_in_macro_300s_mode():
    tracker = FlowTracker()
    start = 5000.0
    window_sec = 300.0
    end = start + window_sec

    norm = NormalTrafficGenerator(rate_hz=2.0, seed=17)
    norm.reset(start)
    tracker.ingest_batch(norm.generate_until(end))

    # 30s period (0.0333 Hz), 10% jitter beacon
    import random
    rng = random.Random(31)
    t = start + 1.0
    while t <= end:
        tracker.ingest(PacketEvent(t, "10.20.4.18", "185.220.101.42", rng.randint(50000, 62000), 443, "TCP", 150, TCP_PSH | TCP_ACK, "sim"))
        t += 30.0 + rng.uniform(-0.10, 0.10) * 30.0

    snap = tracker.get_flow_snapshot("10.20.4.18->185.220.101.42:443/TCP", window_sec=window_sec, end_time=end)
    assert snap is not None and snap["packet_count"] >= 9
    cfg = DSPConfig(fs=10.0, window_sec=window_sec, spectrum_method="welch")
    _, sig = resample_series(snap["timestamps"], snap["sizes"], fs=cfg.fs, window_sec=window_sec, end_time=end)
    dsp = analyze_signal(sig, fs=cfg.fs, event_times=snap["timestamps"], event_values=snap["sizes"], config=cfg, include_stft=False)
    sc = score_flow(snap, dsp)

    assert sc["p_score"] >= 68.0
    assert sc["classification"] == "C2_BEACON"
    assert abs(dsp["dominant_freq"] - (1.0 / 30.0)) <= 0.012
    assert abs(dsp["autocorr"]["peak_lag"] - 30.0) <= 4.0

    # Normal Poisson flows stay well below warning threshold
    for s in tracker.get_all_flow_snapshots(window_sec=window_sec, end_time=end):
        if s["dst_ip"] == "185.220.101.42" or s["packet_count"] < 6:
            continue
        _, nsig = resample_series(s["timestamps"], s["sizes"], fs=cfg.fs, window_sec=window_sec, end_time=end)
        ndsp = analyze_signal(nsig, fs=cfg.fs, event_times=s["timestamps"], event_values=s["sizes"], config=cfg, include_stft=False)
        nsc = score_flow(s, ndsp)
        assert nsc["p_score"] < 50.0
