"""Reproducible DSP ablation study for Spectral NetGuard.

Runs two deterministic experiments directly against Spectral NetGuard's existing
core modules (zero duplicated DSP math):

1. Jitter Sweep x Period x Estimator (Raw FFT vs Welch PSD vs Lomb-Scargle)
   over jitter ratios 0%..50% and periods 5s, 10s, 30s with Poisson + bursty
   background traffic.
2. Butterworth Bandpass Filter Ablation (ON vs OFF) across clean control,
   low-frequency drift, high-frequency burst noise, and combined contamination.

Outputs:
  - benchmarks/results/dsp_ablation.csv
  - benchmarks/results/dsp_ablation.json
  - docs/media/bench-jitter-ablation.png
  - docs/media/bench-filter-ablation.png
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import math
import os
import random
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np

# Ensure repository root is importable when executed as a script
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import to_rgba  # noqa: E402
from matplotlib.gridspec import GridSpec  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

from config import MIN_PACKETS_FOR_SCORING, P_SCORE_CRITICAL, P_SCORE_WARNING  # noqa: E402
from core.capture import PacketEvent, TCP_ACK, TCP_PSH  # noqa: E402
from core.dsp_engine import DSPConfig, analyze_signal, compute_spectral_entropy  # noqa: E402
from core.flow_tracker import FlowTracker, resample_series  # noqa: E402
from core.scorer import score_flow  # noqa: E402
from simulator.normal_traffic import NormalTrafficGenerator  # noqa: E402

# ---------------------------------------------------------------------------
# Experiment Configuration (deterministic, fixed seed)
# ---------------------------------------------------------------------------
SEED = 42
N_TRIALS = 20

FS = 10.0
EXP1_WINDOW_SEC = 180.0
EXP1_NPERSEG = 512
EXP1_NOVERLAP = 384
EXP1_MACRO_WINDOW_SEC = 300.0
EXP1_MACRO_NPERSEG = 1024
EXP1_MACRO_NOVERLAP = 768
PERIODS_SEC = (5.0, 10.0, 30.0)
JITTER_RATIOS = (0.00, 0.05, 0.10, 0.15, 0.20, 0.30, 0.40, 0.50)
ESTIMATORS = ("fft", "welch", "lomb_scargle")

EXP2_WINDOW_SEC = 60.0
EXP2_NPERSEG = 256
EXP2_NOVERLAP = 192
EXP2_PERIODS_SEC = (2.0, 5.0)
EXP2_JITTER = 0.20
EXP2_SCENARIOS = (
    "clean_control",
    "low_freq_drift",
    "high_freq_bursts",
    "combined_drift_and_bursts",
)

RESULTS_DIR = REPO_ROOT / "benchmarks" / "results"
MEDIA_DIR = REPO_ROOT / "docs" / "media"

# Spectral NetGuard "Phosphor Lab" Golden-Angle OKLCH Palette
PALETTE = {
    "fig_bg": "#050908",
    "ax_bg": "#0B1210",
    "grid": "#1A2421",
    "spine": "#242C2A",
    "text": "#E6EBE8",
    "text_sec": "#9CA6A2",
    "text_muted": "#868E8B",
    "welch": "#4ED79E",
    "lomb_scargle": "#7FB3A0",
    "fft": "#BB99F6",
    "critical": "#F05653",
    "gain": "#4ED79E",
    "p5s": "#4ED79E",
    "p10s": "#7FB3A0",
    "p30s": "#BB99F6",
}


# ---------------------------------------------------------------------------
# Estimator View Helper (reads arrays already computed by analyze_signal)
# ---------------------------------------------------------------------------
def estimator_dsp_view(dsp_res: dict, method: str) -> dict:
    """Return a view of analyze_signal() output parameterized by a specific estimator.

    core.dsp_engine.analyze_signal() computes Welch, FFT, and Lomb-Scargle in one pass,
    but populates top-level spectral_entropy and pmr_db from Welch PSD regardless of
    spectrum_method. To compare estimators fairly in score_flow(), this helper exposes
    each estimator's own already-computed entropy, PMR (dB), and dominant frequency.
    """
    if method == "welch":
        return dsp_res

    view = dict(dsp_res)
    if method == "fft":
        fft_f = np.asarray(dsp_res["fft"]["freqs"], dtype=np.float64)
        fft_psd = np.asarray(dsp_res["fft"]["psd"], dtype=np.float64)
        fft_entropy = compute_spectral_entropy(fft_psd)
        if fft_psd.size > 2:
            non_dc = fft_psd[1:]
            peak_idx = int(np.argmax(non_dc)) + 1
            dom_freq = float(dsp_res["fft"].get("fundamental_freq", fft_f[peak_idx]))
            median_floor = max(float(np.median(non_dc)), 1e-12)
            fft_pmr_db = float(10.0 * math.log10(max(float(fft_psd[peak_idx]), 1e-12) / median_floor))
        else:
            dom_freq, fft_pmr_db = 0.0, 0.0
        view["spectral_entropy"] = round(fft_entropy, 4)
        view["pmr_db"] = round(fft_pmr_db, 2)
        view["dominant_freq"] = round(dom_freq, 4)
        view["dominant_period_sec"] = round(1.0 / max(dom_freq, 1e-6), 2)
        view["active_method"] = "fft"
        return view

    if method == "lomb_scargle":
        ls = dsp_res["lomb_scargle"]
        ls_pmr = float(ls.get("pmr", 1.0))
        ls_pmr_db = float(10.0 * math.log10(max(ls_pmr, 1e-12)))
        ls_dom = float(ls.get("dominant_freq", 0.0))
        view["spectral_entropy"] = round(float(dsp_res["lomb_entropy"]), 4)
        view["pmr_db"] = round(ls_pmr_db, 2)
        view["dominant_freq"] = round(ls_dom, 4)
        view["dominant_period_sec"] = round(1.0 / max(ls_dom, 1e-6), 2)
        view["active_method"] = "lomb_scargle"
        return view

    raise ValueError(f"Unsupported estimator method: {method!r}")


# ---------------------------------------------------------------------------
# Deterministic Packet Generators
# ---------------------------------------------------------------------------
def _gen_beacon_packets(
    start_ts: float,
    duration_sec: float,
    period_sec: float,
    jitter_ratio: float,
    rng: random.Random,
    src_ip: str = "10.20.4.18",
    dst_ip: str = "185.220.101.42",
    dst_port: int = 443,
) -> List[PacketEvent]:
    """Generate uniform-jittered beacon packets without C2BeaconGenerator's 0.45 cap."""
    packets: List[PacketEvent] = []
    t = start_ts + rng.uniform(0.05, min(0.5, period_sec * 0.25))
    end_ts = start_ts + duration_sec
    while t <= end_ts:
        size = 148 + rng.randint(0, 6)
        sport = rng.randint(50000, 62000)
        packets.append(
            PacketEvent(
                timestamp=t,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dst_port,
                protocol="TCP",
                length=size,
                tcp_flags=TCP_PSH | TCP_ACK,
                source="sim",
            )
        )
        delta = period_sec + rng.uniform(-jitter_ratio, jitter_ratio) * period_sec
        t += max(0.25, delta)
    return packets


def _gen_bursty_human_packets(
    start_ts: float,
    duration_sec: float,
    rng: random.Random,
) -> List[PacketEvent]:
    """Generate 3 synthetic bursty/non-periodic human flows (log-normal IAT, CV ~ 0.9-1.5)."""
    specs = (
        ("10.20.4.40", "172.67.14.20", 443, 0.20, 1.05),
        ("10.20.4.41", "142.250.185.78", 443, 0.35, 1.15),
        ("10.20.4.42", "52.94.236.248", 443, 0.50, 0.95),
    )
    end_ts = start_ts + duration_sec
    packets: List[PacketEvent] = []
    for src, dst, dport, mu, sigma in specs:
        t = start_ts + rng.expovariate(0.4)
        while t <= end_ts:
            gap = rng.lognormvariate(mu, sigma)
            # Clip extreme tail so flows keep enough packets to enter scoring pool
            gap = min(max(gap, 0.08), 18.0)
            size = rng.randint(96, 1460)
            packets.append(
                PacketEvent(
                    timestamp=t,
                    src_ip=src,
                    dst_ip=dst,
                    src_port=rng.randint(49152, 65500),
                    dst_port=dport,
                    protocol="TCP",
                    length=size,
                    tcp_flags=TCP_PSH | TCP_ACK,
                    source="sim",
                )
            )
            t += gap
    return packets


def _gen_hf_burst_packets(
    start_ts: float,
    duration_sec: float,
    rng: random.Random,
    src_ip: str = "10.20.4.18",
    dst_ip: str = "185.220.101.42",
    dst_port: int = 443,
) -> List[PacketEvent]:
    """Generate short high-frequency packet bursts (~3.1 Hz & ~4.2 Hz chatter) on a flow."""
    packets: List[PacketEvent] = []
    burst_centers = [6.0, 19.0, 33.0, 46.0, 54.0]
    for idx, center in enumerate(burst_centers):
        freq = 3.1 if idx % 2 == 0 else 4.2
        step = 1.0 / freq
        t_start = max(0.2, center - 2.2)
        t_end = min(duration_sec - 0.2, center + 2.2)
        t = t_start
        while t <= t_end:
            packets.append(
                PacketEvent(
                    timestamp=start_ts + t + rng.uniform(-0.02, 0.02),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=rng.randint(50000, 62000),
                    dst_port=dst_port,
                    protocol="TCP",
                    length=rng.randint(84, 320),
                    tcp_flags=TCP_PSH | TCP_ACK,
                    source="sim",
                )
            )
            t += step
    return packets


# ---------------------------------------------------------------------------
# Experiment 1: Jitter Sweep x Period x Estimator
# ---------------------------------------------------------------------------
def run_jitter_ablation() -> Tuple[List[dict], dict]:
    print(f"[Exp 1] Jitter sweep: periods={PERIODS_SEC}, jitter={JITTER_RATIOS}, trials={N_TRIALS} (T=30s uses 300s Macro)")
    beacon_id = "10.20.4.18->185.220.101.42:443/TCP"
    start_ts = 1_700_000_000.0

    rows: List[dict] = []
    normal_pool_scores: Dict[str, List[float]] = {m: [] for m in ESTIMATORS}
    normal_pool_counts = 0

    for period in PERIODS_SEC:
        f_true = 1.0 / period
        is_macro = period >= 20.0
        win_sec = EXP1_MACRO_WINDOW_SEC if is_macro else EXP1_WINDOW_SEC
        nperseg = EXP1_MACRO_NPERSEG if is_macro else EXP1_NPERSEG
        noverlap = EXP1_MACRO_NOVERLAP if is_macro else EXP1_NOVERLAP
        cfg = DSPConfig(
            fs=FS,
            window_sec=win_sec,
            nperseg=nperseg,
            noverlap=noverlap,
            window_fn="hann",
            detrend="linear",
            filter_type="none",
            spectrum_method="welch",
        ).normalized()
        end_ts = start_ts + win_sec

        for jitter in JITTER_RATIOS:
            per_est: Dict[str, dict] = {
                m: {
                    "beacon_p": [],
                    "normal_p": [],
                    "freq_err": [],
                    "pmr_db": [],
                    "entropy": [],
                    "crit_hits": 0,
                    "warn_hits": 0,
                    "fp_crit": 0,
                    "fp_warn": 0,
                    "n_norm": 0,
                    "n_beacon": 0,
                }
                for m in ESTIMATORS
            }

            for trial in range(N_TRIALS):
                trial_seed = SEED + int(period * 1000) + int(jitter * 10000) + trial * 17
                rng = random.Random(trial_seed)

                tracker = FlowTracker()
                norm_gen = NormalTrafficGenerator(rate_hz=2.8, seed=trial_seed + 1)
                norm_gen.reset(start_ts)
                tracker.ingest_batch(norm_gen.generate_until(end_ts))
                tracker.ingest_batch(_gen_bursty_human_packets(start_ts, win_sec, rng))
                tracker.ingest_batch(
                    _gen_beacon_packets(start_ts, win_sec, period, jitter, rng)
                )

                snaps = tracker.get_all_flow_snapshots(window_sec=win_sec, end_time=end_ts)
                for snap in snaps:
                    is_beacon = snap["flow_id"] == beacon_id
                    if snap["packet_count"] < MIN_PACKETS_FOR_SCORING:
                        continue
                    _t_rel, sig = resample_series(
                        snap["timestamps"],
                        snap["sizes"],
                        fs=cfg.fs,
                        window_sec=win_sec,
                        end_time=end_ts,
                        metric="count",
                    )
                    base_dsp = analyze_signal(
                        sig,
                        fs=cfg.fs,
                        event_times=snap["timestamps"],
                        event_values=snap["sizes"],
                        config=cfg,
                        include_stft=False,
                    )
                    for method in ESTIMATORS:
                        dsp_view = estimator_dsp_view(base_dsp, method)
                        sc = score_flow(snap, dsp_view)
                        bucket = per_est[method]
                        if is_beacon:
                            f_det = float(dsp_view["dominant_freq"])
                            rel_err = abs(f_det - f_true) / f_true
                            bucket["beacon_p"].append(sc["p_score"])
                            bucket["freq_err"].append(rel_err)
                            bucket["pmr_db"].append(float(dsp_view["pmr_db"]))
                            bucket["entropy"].append(float(dsp_view["spectral_entropy"]))
                            bucket["n_beacon"] += 1
                            if sc["p_score"] >= P_SCORE_CRITICAL:
                                bucket["crit_hits"] += 1
                            if sc["p_score"] >= P_SCORE_WARNING:
                                bucket["warn_hits"] += 1
                        else:
                            bucket["normal_p"].append(sc["p_score"])
                            bucket["n_norm"] += 1
                            normal_pool_scores[method].append(sc["p_score"])
                            if method == "welch":
                                normal_pool_counts += 1
                            if sc["p_score"] >= P_SCORE_CRITICAL:
                                bucket["fp_crit"] += 1
                            if sc["p_score"] >= P_SCORE_WARNING:
                                bucket["fp_warn"] += 1

            for method in ESTIMATORS:
                b = per_est[method]
                nb = max(b["n_beacon"], 1)
                nn = max(b["n_norm"], 1)
                mean_bp = float(np.mean(b["beacon_p"])) if b["beacon_p"] else 0.0
                std_bp = float(np.std(b["beacon_p"])) if b["beacon_p"] else 0.0
                mean_np = float(np.mean(b["normal_p"])) if b["normal_p"] else 0.0
                rows.append(
                    {
                        "period_sec": period,
                        "f_true_hz": round(f_true, 5),
                        "jitter_ratio": jitter,
                        "jitter_pct": int(round(jitter * 100)),
                        "estimator": method,
                        "n_beacon_trials": b["n_beacon"],
                        "n_normal_flows": b["n_norm"],
                        "recall_critical_pct": round(100.0 * b["crit_hits"] / nb, 2),
                        "recall_warning_pct": round(100.0 * b["warn_hits"] / nb, 2),
                        "mean_beacon_p_score": round(mean_bp, 2),
                        "std_beacon_p_score": round(std_bp, 2),
                        "mean_normal_p_score": round(mean_np, 2),
                        "p_score_separation": round(mean_bp - mean_np, 2),
                        "mean_freq_rel_error": round(float(np.mean(b["freq_err"])), 4) if b["freq_err"] else 0.0,
                        "median_freq_rel_error": round(float(np.median(b["freq_err"])), 4) if b["freq_err"] else 0.0,
                        "mean_pmr_db": round(float(np.mean(b["pmr_db"])), 2) if b["pmr_db"] else 0.0,
                        "mean_spectral_entropy": round(float(np.mean(b["entropy"])), 4) if b["entropy"] else 1.0,
                        "fpr_critical_pct": round(100.0 * b["fp_crit"] / nn, 2),
                        "fpr_warning_pct": round(100.0 * b["fp_warn"] / nn, 2),
                    }
                )

    normal_summary = {}
    for method in ESTIMATORS:
        arr = np.asarray(normal_pool_scores[method], dtype=np.float64)
        normal_summary[method] = {
            "n_flows": int(arr.size),
            "mean_p_score": round(float(np.mean(arr)), 2),
            "median_p_score": round(float(np.median(arr)), 2),
            "std_p_score": round(float(np.std(arr)), 2),
            "p95_p_score": round(float(np.percentile(arr, 95)), 2),
            "max_p_score": round(float(np.max(arr)), 2),
            "fpr_critical_pct": round(100.0 * float(np.mean(arr >= P_SCORE_CRITICAL)), 3),
            "fpr_warning_pct": round(100.0 * float(np.mean(arr >= P_SCORE_WARNING)), 3),
        }

    return rows, {"total_normal_flow_evals_per_estimator": normal_pool_counts, "by_estimator": normal_summary}


# ---------------------------------------------------------------------------
# Experiment 2: Butterworth Filter Ablation (ON vs OFF)
# ---------------------------------------------------------------------------
def _beacon_band_snr_db(welch_freqs: np.ndarray, welch_psd: np.ndarray, f_true: float, bw: float = 0.08) -> float:
    non_dc = welch_psd[1:]
    if non_dc.size == 0:
        return 0.0
    mask = (welch_freqs >= max(0.01, f_true - bw)) & (welch_freqs <= f_true + bw)
    if not np.any(mask):
        idx = int(np.argmin(np.abs(welch_freqs - f_true)))
        sig_pow = float(welch_psd[idx])
    else:
        sig_pow = float(np.max(welch_psd[mask]))
    med_floor = max(float(np.median(non_dc)), 1e-12)
    return float(10.0 * math.log10(max(sig_pow, 1e-12) / med_floor))


def run_filter_ablation() -> List[dict]:
    print(f"[Exp 2] Butterworth ablation: periods={EXP2_PERIODS_SEC}, scenarios={EXP2_SCENARIOS}, trials={N_TRIALS}")
    cfg_off = DSPConfig(
        fs=FS,
        window_sec=EXP2_WINDOW_SEC,
        nperseg=EXP2_NPERSEG,
        noverlap=EXP2_NOVERLAP,
        window_fn="hann",
        detrend="linear",
        filter_type="none",
        spectrum_method="welch",
    ).normalized()
    cfg_on = DSPConfig(
        fs=FS,
        window_sec=EXP2_WINDOW_SEC,
        nperseg=EXP2_NPERSEG,
        noverlap=EXP2_NOVERLAP,
        window_fn="hann",
        detrend="linear",
        filter_type="bandpass",
        low_cut=0.08,
        high_cut=1.5,
        filter_order=4,
        spectrum_method="welch",
    ).normalized()

    start_ts = 1_700_100_000.0
    end_ts = start_ts + EXP2_WINDOW_SEC
    beacon_id = "10.20.4.18->185.220.101.42:443/TCP"

    out_rows: List[dict] = []
    for period in EXP2_PERIODS_SEC:
        f_true = 1.0 / period
        for scenario in EXP2_SCENARIOS:
            acc = {
                state: {
                    "snr_db": [],
                    "pmr_db": [],
                    "freq_err": [],
                    "freq_ok": 0,
                    "entropy": [],
                    "acf_peak": [],
                    "sig_p": [],
                    "sig_det": 0,
                    "mux_p": [],
                    "mux_det": 0,
                }
                for state in ("off", "on")
            }

            for trial in range(N_TRIALS):
                t_seed = SEED + 50000 + int(period * 100) + EXP2_SCENARIOS.index(scenario) * 1000 + trial * 31
                rng = random.Random(t_seed)
                np_rng = np.random.default_rng(t_seed)

                beacon_pkts = _gen_beacon_packets(start_ts, EXP2_WINDOW_SEC, period, EXP2_JITTER, rng)
                tracker_clean = FlowTracker()
                tracker_clean.ingest_batch(beacon_pkts)
                snap_clean = tracker_clean.get_flow_snapshot(beacon_id, window_sec=EXP2_WINDOW_SEC, end_time=end_ts)
                assert snap_clean is not None

                t_rel, raw_clean = resample_series(
                    snap_clean["timestamps"],
                    snap_clean["sizes"],
                    fs=FS,
                    window_sec=EXP2_WINDOW_SEC,
                    end_time=end_ts,
                    metric="count",
                )
                t_sec = t_rel - t_rel[0]
                sig = raw_clean.copy()

                if scenario in ("low_freq_drift", "combined_drift_and_bursts"):
                    # Slow 0.025 Hz baseline sine + linear/quadratic wander (~2.5x beacon peak)
                    drift = (
                        2.0 * np.sin(2.0 * math.pi * 0.025 * t_sec + float(np_rng.uniform(0, 2 * math.pi)))
                        + 1.6 * (t_sec / EXP2_WINDOW_SEC)
                        + 1.2 * ((t_sec / EXP2_WINDOW_SEC - 0.5) ** 2)
                    )
                    sig = sig + drift

                if scenario in ("high_freq_bursts", "combined_drift_and_bursts"):
                    # Strong 3.1 Hz and 4.2 Hz bursty chatter + high-band noise (> 2.5 Hz)
                    burst_env = np.zeros_like(t_sec)
                    for center in (10.0, 24.0, 38.0, 51.0):
                        burst_env += np.exp(-0.5 * ((t_sec - center) / 2.2) ** 2)
                    hf_tones = burst_env * (
                        2.4 * np.sin(2.0 * math.pi * 3.1 * t_sec + float(np_rng.uniform(0, 2 * math.pi)))
                        + 2.1 * np.sin(2.0 * math.pi * 4.2 * t_sec + float(np_rng.uniform(0, 2 * math.pi)))
                    )
                    # High-pass noise via simple first difference of white Gaussian
                    wn = np_rng.standard_normal(t_sec.size + 1)
                    hf_noise = 0.55 * np.diff(wn)
                    sig = sig + hf_tones + hf_noise

                # Also build a real multiplexed packet flow (burst packets share tuple)
                tracker_mux = FlowTracker()
                mux_pkts = list(beacon_pkts)
                if scenario in ("high_freq_bursts", "combined_drift_and_bursts"):
                    mux_pkts.extend(_gen_hf_burst_packets(start_ts, EXP2_WINDOW_SEC, rng))
                mux_pkts.sort(key=lambda p: p.timestamp)
                tracker_mux.ingest_batch(mux_pkts)
                snap_mux = tracker_mux.get_flow_snapshot(beacon_id, window_sec=EXP2_WINDOW_SEC, end_time=end_ts)
                assert snap_mux is not None
                _tm, sig_mux = resample_series(
                    snap_mux["timestamps"],
                    snap_mux["sizes"],
                    fs=FS,
                    window_sec=EXP2_WINDOW_SEC,
                    end_time=end_ts,
                    metric="count",
                )
                if scenario in ("low_freq_drift", "combined_drift_and_bursts"):
                    drift_m = (
                        2.0 * np.sin(2.0 * math.pi * 0.025 * t_sec + 0.5)
                        + 1.6 * (t_sec / EXP2_WINDOW_SEC)
                        + 1.2 * ((t_sec / EXP2_WINDOW_SEC - 0.5) ** 2)
                    )
                    sig_mux = sig_mux + drift_m

                for state, cfg in (("off", cfg_off), ("on", cfg_on)):
                    dsp = analyze_signal(sig, fs=FS, config=cfg, include_stft=False)
                    wf = np.asarray(dsp["welch"]["freqs"], dtype=np.float64)
                    wpsd = np.asarray(dsp["welch"]["psd"], dtype=np.float64)
                    snr_db = _beacon_band_snr_db(wf, wpsd, f_true, bw=0.08)
                    f_det = float(dsp["dominant_freq"])
                    rel_err = abs(f_det - f_true) / f_true

                    # Signal-path-only score_flow() isolating Butterworth effect (no timestamps)
                    sc_sig = score_flow(
                        {
                            "packet_count": max(12, int(snap_clean["packet_count"])),
                            "iat_cv": 0.22,
                            "protocol": "TCP",
                            "flags": {},
                            "timestamps": None,
                        },
                        dsp,
                    )

                    # End-to-end multiplexed packet stream
                    dsp_mux = analyze_signal(
                        sig_mux,
                        fs=FS,
                        event_times=snap_mux["timestamps"],
                        event_values=snap_mux["sizes"],
                        config=cfg,
                        include_stft=False,
                    )
                    sc_mux = score_flow(snap_mux, dsp_mux)

                    b = acc[state]
                    b["snr_db"].append(snr_db)
                    b["pmr_db"].append(float(dsp["pmr_db"]))
                    b["freq_err"].append(rel_err)
                    if rel_err <= 0.15:
                        b["freq_ok"] += 1
                    b["entropy"].append(float(dsp["spectral_entropy"]))
                    b["acf_peak"].append(float(dsp["autocorr"]["peak_val"]))
                    b["sig_p"].append(float(sc_sig["p_score"]))
                    if sc_sig["p_score"] >= P_SCORE_CRITICAL:
                        b["sig_det"] += 1
                    b["mux_p"].append(float(sc_mux["p_score"]))
                    if sc_mux["p_score"] >= P_SCORE_CRITICAL:
                        b["mux_det"] += 1

            off_snr = float(np.mean(acc["off"]["snr_db"]))
            on_snr = float(np.mean(acc["on"]["snr_db"]))
            off_pmr = float(np.mean(acc["off"]["pmr_db"]))
            on_pmr = float(np.mean(acc["on"]["pmr_db"]))

            for state in ("off", "on"):
                b = acc[state]
                out_rows.append(
                    {
                        "period_sec": period,
                        "f_true_hz": round(f_true, 4),
                        "scenario": scenario,
                        "filter_state": state,
                        "filter_label": "Bandpass (0.08–1.5 Hz, O4)" if state == "on" else "Filter OFF",
                        "beacon_band_snr_db": round(float(np.mean(b["snr_db"])), 2),
                        "snr_gain_db": round(on_snr - off_snr, 2) if state == "on" else 0.0,
                        "mean_pmr_db": round(float(np.mean(b["pmr_db"])), 2),
                        "pmr_gain_db": round(on_pmr - off_pmr, 2) if state == "on" else 0.0,
                        "freq_recovery_rate_pct": round(100.0 * b["freq_ok"] / N_TRIALS, 2),
                        "mean_freq_rel_error": round(float(np.mean(b["freq_err"])), 4),
                        "mean_spectral_entropy": round(float(np.mean(b["entropy"])), 4),
                        "mean_acf_peak": round(float(np.mean(b["acf_peak"])), 4),
                        "signal_p_score": round(float(np.mean(b["sig_p"])), 2),
                        "signal_detection_rate_pct": round(100.0 * b["sig_det"] / N_TRIALS, 2),
                        "multiplexed_p_score": round(float(np.mean(b["mux_p"])), 2),
                        "multiplexed_detection_rate_pct": round(100.0 * b["mux_det"] / N_TRIALS, 2),
                    }
                )
    return out_rows


# ---------------------------------------------------------------------------
# Dark Navy-Slate Publication-Grade Charts
# ---------------------------------------------------------------------------
def _style_ax(ax: plt.Axes) -> None:
    ax.set_facecolor(PALETTE["ax_bg"])
    ax.grid(True, color=PALETTE["grid"], linewidth=0.75, alpha=0.85)
    ax.set_axisbelow(True)
    for spine in ax.spines.values():
        spine.set_color(PALETTE["spine"])
        spine.set_linewidth(0.9)
    ax.tick_params(colors=PALETTE["text_muted"], labelsize=8.5)
    ax.xaxis.label.set_color(PALETTE["text_sec"])
    ax.yaxis.label.set_color(PALETTE["text_sec"])
    ax.title.set_color(PALETTE["text"])


def _apply_dark_rc() -> None:
    plt.rcParams.update({
        "text.color": PALETTE["text"],
        "axes.labelcolor": PALETTE["text_sec"],
        "axes.titlecolor": PALETTE["text"],
        "xtick.color": PALETTE["text_muted"],
        "ytick.color": PALETTE["text_muted"],
    })


def plot_jitter_ablation(rows: List[dict], normal_summary: dict, out_path: Path) -> None:
    _apply_dark_rc()
    fig = plt.figure(figsize=(14.2, 9.2), dpi=170, facecolor=PALETTE["fig_bg"])
    gs = GridSpec(2, 2, figure=fig, hspace=0.35, wspace=0.22, left=0.065, right=0.965, top=0.88, bottom=0.085)

    fig.suptitle(
        "Spectral NetGuard — DSP Jitter Sweep & Estimator Ablation",
        color=PALETTE["text"],
        fontsize=15,
        fontweight="bold",
        x=0.065,
        ha="left",
        y=0.96,
    )
    fig.text(
        0.065,
        0.923,
        f"Cepstrum + Harmonic-Comb f0 · seed={SEED} · {N_TRIALS} trials/cell · 5s/10s: {int(EXP1_WINDOW_SEC)}s (nperseg={EXP1_NPERSEG}) · 30s: {int(EXP1_MACRO_WINDOW_SEC)}s Macro (nperseg={EXP1_MACRO_NPERSEG})",
        color=PALETTE["text_muted"],
        fontsize=8.9,
    )

    def _series(period: float, est: str, key: str) -> Tuple[List[int], List[float]]:
        sub = sorted([r for r in rows if r["period_sec"] == period and r["estimator"] == est], key=lambda x: x["jitter_pct"])
        return [r["jitter_pct"] for r in sub], [r[key] for r in sub]

    # Panel 1: Beacon Detection Rate (Recall % @ Critical P>=68) vs Jitter
    ax1 = fig.add_subplot(gs[0, 0])
    _style_ax(ax1)
    for period, color in ((5.0, PALETTE["p5s"]), (10.0, PALETTE["p10s"]), (30.0, PALETTE["p30s"])):
        jx, ry = _series(period, "welch", "recall_critical_pct")
        ax1.plot(jx, ry, color=color, linewidth=2.2, marker="o", markersize=5, label=f"T={int(period)}s · Welch")
        _, ry_fft = _series(period, "fft", "recall_critical_pct")
        _, ry_ls = _series(period, "lomb_scargle", "recall_critical_pct")
        ax1.plot(jx, ry_fft, color=color, linewidth=1.0, linestyle="--", alpha=0.55)
        ax1.plot(jx, ry_ls, color=color, linewidth=1.0, linestyle=":", alpha=0.65)
    ax1.set_title("Beacon Detection Rate (Recall % at Critical P ≥ 68)", fontsize=10.8, fontweight="bold", loc="left", pad=8)
    ax1.set_xlabel("Timing Jitter (± % of period)", fontsize=9.2)
    ax1.set_ylabel("Recall (%)", fontsize=9.2)
    ax1.set_ylim(-4, 108)
    ax1.set_xticks([int(j * 100) for j in JITTER_RATIOS])
    ax1.legend(
        frameon=True, facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["spine"],
        labelcolor=PALETTE["text_sec"], fontsize=8.0, loc="lower left",
        title="Solid: Welch · Dash: FFT · Dot: LS", title_fontsize=7.3,
    )
    ax1.get_legend().get_title().set_color(PALETTE["text_muted"])

    # Panel 2: Dominant Frequency Relative Error (|f_det - f_true| / f_true)
    ax2 = fig.add_subplot(gs[0, 1])
    _style_ax(ax2)
    est_styles = (
        ("welch", "Welch PSD", PALETTE["welch"], "-", "o"),
        ("fft", "Raw FFT", PALETTE["fft"], "--", "s"),
        ("lomb_scargle", "Lomb-Scargle", PALETTE["lomb_scargle"], ":", "^"),
    )
    for est, label, color, ls, mk in est_styles:
        jx, ey5 = _series(5.0, est, "median_freq_rel_error")
        _, ey10 = _series(10.0, est, "median_freq_rel_error")
        ax2.plot(jx, np.array(ey5) * 100.0, color=color, linestyle=ls, marker=mk, markersize=4.8, linewidth=1.9, label=f"{label} (T=5s)")
        ax2.plot(jx, np.array(ey10) * 100.0, color=color, linestyle=ls, marker=mk, markersize=3.8, linewidth=1.2, alpha=0.55, label=f"{label} (T=10s)")
    # Annotate T=30s median error in Macro 300s mode
    err30_w = _series(30.0, "welch", "median_freq_rel_error")[1][0] * 100.0
    err30_ls = _series(30.0, "lomb_scargle", "median_freq_rel_error")[1][0] * 100.0
    ax2.text(
        0.02, 0.96,
        f"Power Cepstrum + Comb f0 (Macro 300s for T=30s)\nT=30s @0%: Welch {err30_w:.1f}% · LS {err30_ls:.1f}% err",
        transform=ax2.transAxes, fontsize=7.4, color=PALETTE["text_muted"], va="top",
        bbox=dict(boxstyle="round,pad=0.35", facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["spine"], alpha=0.94),
    )
    ax2.set_title("Median Dominant Freq Error (|f_det − f_true| / f_true)", fontsize=10.8, fontweight="bold", loc="left", pad=8, color=PALETTE["text"])
    ax2.set_xlabel("Timing Jitter (± % of period)", fontsize=9.2)
    ax2.set_ylabel("Relative Frequency Error (%, symlog)", fontsize=9.2)
    ax2.set_xticks([int(j * 100) for j in JITTER_RATIOS])
    ax2.set_yscale("symlog", linthresh=15.0, linscale=1.15)
    ax2.set_yticks([0, 5, 10, 20, 50, 100, 500, 2000])
    ax2.yaxis.set_major_formatter(FuncFormatter(lambda v, _pos: f"{int(round(v))}"))
    ax2.yaxis.set_minor_locator(plt.NullLocator())
    ax2.set_ylim(-1.2, 5200)
    ax2.legend(
        frameon=True, facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["spine"],
        labelcolor=PALETTE["text_sec"], fontsize=7.2, loc="upper left", bbox_to_anchor=(0.01, 0.805), ncol=2,
    )

    # Panel 3: Mean P-Score Separation (Beacon - Normal)
    ax3 = fig.add_subplot(gs[1, 0])
    _style_ax(ax3)
    for period, color in ((5.0, PALETTE["p5s"]), (10.0, PALETTE["p10s"]), (30.0, PALETTE["p30s"])):
        jx, sy = _series(period, "welch", "p_score_separation")
        ax3.plot(jx, sy, color=color, linewidth=2.2, marker="o", markersize=5, label=f"T={int(period)}s · Welch")
        _, sy_ls = _series(period, "lomb_scargle", "p_score_separation")
        ax3.plot(jx, sy_ls, color=color, linewidth=1.1, linestyle=":", alpha=0.7)
    ax3.axhline(0.0, color=PALETTE["spine"], linewidth=1.0)
    ax3.set_title("Mean P-Score Separation (Beacon − Normal)", fontsize=10.8, fontweight="bold", loc="left", pad=8)
    ax3.set_xlabel("Timing Jitter (± % of period)", fontsize=9.2)
    ax3.set_ylabel("Δ P-Score (points)", fontsize=9.2)
    ax3.set_xticks([int(j * 100) for j in JITTER_RATIOS])
    ax3.legend(
        frameon=True, facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["spine"],
        labelcolor=PALETTE["text_sec"], fontsize=8.0, loc="lower left",
    )

    # Panel 4: Benign P-Score Margin (Median / p95 / Max) & FPR
    ax4 = fig.add_subplot(gs[1, 1])
    _style_ax(ax4)
    labels = ["Raw FFT", "Welch PSD", "Lomb-Scargle"]
    keys = ["fft", "welch", "lomb_scargle"]
    by_est = normal_summary["by_estimator"]
    n_evals = normal_summary["total_normal_flow_evals_per_estimator"]
    x = np.arange(len(keys))
    w = 0.24
    medians = [by_est[k].get("median_p_score", by_est[k]["mean_p_score"]) for k in keys]
    p95s = [by_est[k]["p95_p_score"] for k in keys]
    maxes = [by_est[k]["max_p_score"] for k in keys]
    max_fpr = max(
        max(by_est[k]["fpr_warning_pct"], by_est[k]["fpr_critical_pct"]) for k in keys
    )

    bm = ax4.bar(x - w, medians, width=w, color=PALETTE["lomb_scargle"], edgecolor=PALETTE["fig_bg"], label="Median")
    bp = ax4.bar(x, p95s, width=w, color=PALETTE["welch"], edgecolor=PALETTE["fig_bg"], label="p95")
    bx = ax4.bar(x + w, maxes, width=w, color=PALETTE["fft"], edgecolor=PALETTE["fig_bg"], label="Max")
    for bars in (bm, bp, bx):
        for bar in bars:
            h = bar.get_height()
            ax4.text(
                bar.get_x() + bar.get_width() / 2, h + 1.1, f"{h:.1f}",
                ha="center", va="bottom", color=PALETTE["text"], fontsize=7.6, fontweight="bold",
            )
    ax4.axhline(P_SCORE_WARNING, color=PALETTE["text_muted"], linestyle="--", linewidth=1.15)
    ax4.axhline(P_SCORE_CRITICAL, color=PALETTE["critical"], linestyle="--", linewidth=1.25)
    ax4.text(2.45, P_SCORE_WARNING + 1.2, f"Warning (P = {int(P_SCORE_WARNING)})", ha="right", va="bottom", color=PALETTE["text_sec"], fontsize=7.6)
    ax4.text(2.45, P_SCORE_CRITICAL + 1.2, f"Critical (P = {int(P_SCORE_CRITICAL)})", ha="right", va="bottom", color=PALETTE["critical"], fontsize=7.6, fontweight="bold")
    ax4.text(
        0.02, 0.96,
        f"FPR = {max_fpr:.2f}% @ P≥{int(P_SCORE_WARNING)} & P≥{int(P_SCORE_CRITICAL)} (n = {n_evals:,})",
        transform=ax4.transAxes, ha="left", va="top",
        color=PALETTE["welch"], fontsize=8.2, fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.35", facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["welch"], linewidth=1.0, alpha=0.96),
    )
    ax4.set_title(
        f"Benign P-Score Margin & FPR (n={n_evals:,} Normal/Bursty Flows)",
        fontsize=10.8, fontweight="bold", loc="left", pad=8,
    )
    ax4.set_xticks(x)
    ax4.set_xticklabels(labels, color=PALETTE["text_sec"], fontsize=8.6)
    ax4.set_ylabel("Benign P-Score (0–100)", fontsize=9.2)
    ax4.set_yticks([0, 10, 20, 30, 40, 50, 60, 70, 80])
    ax4.set_ylim(0, 82)
    ax4.legend(
        frameon=True, facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["spine"],
        labelcolor=PALETTE["text_sec"], fontsize=7.8, loc="center left", bbox_to_anchor=(0.015, 0.72), ncol=3,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, facecolor=PALETTE["fig_bg"])
    plt.close(fig)


def plot_filter_ablation(rows: List[dict], out_path: Path) -> None:
    _apply_dark_rc()
    fig = plt.figure(figsize=(14.6, 6.0), dpi=170, facecolor=PALETTE["fig_bg"])
    gs = GridSpec(1, 3, figure=fig, wspace=0.23, left=0.055, right=0.975, top=0.79, bottom=0.23)

    fig.suptitle(
        "Spectral NetGuard — Butterworth Bandpass Filter Ablation (ON vs OFF)",
        color=PALETTE["text"],
        fontsize=14.5,
        fontweight="bold",
        x=0.055,
        ha="left",
        y=0.94,
    )
    fig.text(
        0.055,
        0.872,
        f"T=2.0s (0.50 Hz, 20% jitter) · Bandpass 0.08–1.50 Hz O4 zero-phase · {N_TRIALS} trials/scenario · Peak-to-median dB reflects out-of-band stopband rejection (0.08–1.50 vs 0–5 Hz), not in-band SNR.",
        color=PALETTE["text_muted"],
        fontsize=8.6,
    )

    scen_labels = {
        "clean_control": "Clean\nControl",
        "low_freq_drift": "Low-Freq\nDrift",
        "high_freq_bursts": "HF Burst\nNoise",
        "combined_drift_and_bursts": "Drift +\nHF Bursts",
    }
    period = 2.0
    sub_off = [r for r in rows if r["period_sec"] == period and r["filter_state"] == "off"]
    sub_on = [r for r in rows if r["period_sec"] == period and r["filter_state"] == "on"]
    order_map = {s: i for i, s in enumerate(EXP2_SCENARIOS)}
    sub_off.sort(key=lambda r: order_map[r["scenario"]])
    sub_on.sort(key=lambda r: order_map[r["scenario"]])

    x = np.arange(len(EXP2_SCENARIOS))
    w = 0.34
    xticks = [scen_labels[s] for s in EXP2_SCENARIOS]

    # Panel 1: Beacon-Band SNR (dB)
    ax1 = fig.add_subplot(gs[0, 0])
    _style_ax(ax1)
    y_off = [r["beacon_band_snr_db"] for r in sub_off]
    y_on = [r["beacon_band_snr_db"] for r in sub_on]
    ax1.bar(x - w / 2, y_off, width=w, color=PALETTE["fft"], edgecolor=PALETTE["fig_bg"])
    ax1.bar(x + w / 2, y_on, width=w, color=PALETTE["welch"], edgecolor=PALETTE["fig_bg"])
    for i, (off_v, on_v) in enumerate(zip(y_off, y_on)):
        delta = on_v - off_v
        sign = "+" if delta >= 0 else ""
        color = PALETTE["gain"] if delta >= 0.5 else PALETTE["text_muted"]
        top = max(off_v, on_v, 0.0)
        ax1.text(x[i], top + 0.8, f"{sign}{delta:.1f} dB", ha="center", va="bottom", color=color, fontsize=8.0, fontweight="bold")
    ax1.set_title("Peak vs. Full-Spec Median (dB)", fontsize=10.8, fontweight="bold", loc="left", pad=8, color=PALETTE["text"])
    ax1.set_ylabel("Out-of-Band Ratio (dB)", fontsize=9.2)
    ax1.set_xticks(x)
    ax1.set_xticklabels(xticks, color=PALETTE["text_sec"], fontsize=8.5)
    ax1.set_ylim(min(-5.0, min(y_off + y_on) - 2.0), max(y_off + y_on) + 9.0)

    # Panel 2: Dominant Frequency Recovery Rate (%)
    ax2 = fig.add_subplot(gs[0, 1])
    _style_ax(ax2)
    r_off = [r["freq_recovery_rate_pct"] for r in sub_off]
    r_on = [r["freq_recovery_rate_pct"] for r in sub_on]
    b1 = ax2.bar(x - w / 2, r_off, width=w, color=PALETTE["fft"], edgecolor=PALETTE["fig_bg"])
    b2 = ax2.bar(x + w / 2, r_on, width=w, color=PALETTE["welch"], edgecolor=PALETTE["fig_bg"])
    for bars, dx in ((b1, -0.02), (b2, 0.02)):
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2 + dx, h + 1.8, f"{h:.0f}%", ha="center", va="bottom", color=PALETTE["text"], fontsize=7.4, fontweight="bold")
    ax2.set_title("Dom. Freq Recovery (within ±15%)", fontsize=10.8, fontweight="bold", loc="left", pad=8, color=PALETTE["text"])
    ax2.set_ylabel("Recovery Rate (%)", fontsize=9.2)
    ax2.set_xticks(x)
    ax2.set_xticklabels(xticks, color=PALETTE["text_sec"], fontsize=8.5)
    ax2.set_ylim(0, 118)
    ax2.set_yticks([0, 20, 40, 60, 80, 100])

    # Panel 3: Signal-Path P-Score (isolated score_flow contribution)
    ax3 = fig.add_subplot(gs[0, 2])
    _style_ax(ax3)
    p_off = [r["signal_p_score"] for r in sub_off]
    p_on = [r["signal_p_score"] for r in sub_on]
    b3 = []
    for i, r in enumerate(sub_off):
        if r["freq_recovery_rate_pct"] <= 0.0:
            bars = ax3.bar(
                x[i] - w / 2, p_off[i], width=w,
                facecolor=to_rgba(PALETTE["fft"], 0.34),
                edgecolor=PALETTE["fft"], linewidth=1.05, hatch="///",
            )
        else:
            bars = ax3.bar(
                x[i] - w / 2, p_off[i], width=w,
                facecolor=PALETTE["fft"], edgecolor=PALETTE["fig_bg"],
            )
        b3.extend(bars)
    b4 = ax3.bar(x + w / 2, p_on, width=w, facecolor=PALETTE["welch"], edgecolor=PALETTE["fig_bg"])
    ax3.axhline(P_SCORE_CRITICAL, color=PALETTE["critical"], linestyle="--", linewidth=1.15)
    ax3.axhline(P_SCORE_WARNING, color=PALETTE["text_muted"], linestyle=":", linewidth=1.1)
    for bars in (b3, b4):
        for bar in bars:
            h = bar.get_height()
            ax3.text(bar.get_x() + bar.get_width() / 2, h + 1.5, f"{h:.1f}", ha="center", va="bottom", color=PALETTE["text"], fontsize=7.6, fontweight="bold")
    ax3.text(
        0.5, 0.965, "Hatched: 0% f0 recovery (interferer lock)",
        transform=ax3.transAxes, ha="center", va="top",
        color=PALETTE["text_sec"], fontsize=7.6,
        bbox=dict(boxstyle="round,pad=0.32", facecolor=PALETTE["fig_bg"], edgecolor=PALETTE["fft"], linewidth=0.95, alpha=0.95),
    )
    ax3.set_title("Signal-Path P-Score (isolated DSP)", fontsize=10.8, fontweight="bold", loc="left", pad=8, color=PALETTE["text"])
    ax3.set_ylabel("Mean P-Score (0–100)", fontsize=9.2)
    ax3.set_xticks(x)
    ax3.set_xticklabels(xticks, color=PALETTE["text_sec"], fontsize=8.5)
    ax3.set_ylim(0, 118)

    # Unified centered bottom legend
    legend_handles = [
        Patch(facecolor=PALETTE["fft"], edgecolor=PALETTE["fig_bg"], label="Filter OFF"),
        Patch(facecolor=PALETTE["welch"], edgecolor=PALETTE["fig_bg"], label="Bandpass ON"),
        Patch(facecolor=to_rgba(PALETTE["fft"], 0.34), edgecolor=PALETTE["fft"], hatch="///", linewidth=1.05, label="Filter OFF (0% f0 lock)"),
        Line2D([0], [0], color=PALETTE["critical"], linestyle="--", linewidth=1.3, label=f"Critical ({int(P_SCORE_CRITICAL)})"),
        Line2D([0], [0], color=PALETTE["text_muted"], linestyle=":", linewidth=1.2, label=f"Warning ({int(P_SCORE_WARNING)})"),
    ]
    fig.legend(
        handles=legend_handles,
        loc="lower center", bbox_to_anchor=(0.515, 0.025), ncol=5,
        frameon=True, facecolor=PALETTE["ax_bg"], edgecolor=PALETTE["spine"],
        labelcolor=PALETTE["text_sec"], fontsize=8.4,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, facecolor=PALETTE["fig_bg"])
    plt.close(fig)


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def main() -> None:
    MEDIA_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / "dsp_ablation.json"
    jitter_png = MEDIA_DIR / "bench-jitter-ablation.png"
    filter_png = MEDIA_DIR / "bench-filter-ablation.png"

    if "--replot-only" in sys.argv:
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        plot_jitter_ablation(payload["jitter_sweep"], payload["normal_baseline_summary"], jitter_png)
        plot_filter_ablation(payload["filter_ablation"], filter_png)
        print("Re-plotted charts from existing benchmarks/results/dsp_ablation.json:")
        print(f"  Chart: {jitter_png.relative_to(REPO_ROOT)}")
        print(f"  Chart: {filter_png.relative_to(REPO_ROOT)}")
        return

    t0 = time.perf_counter()

    jitter_rows, normal_summary = run_jitter_ablation()
    filter_rows = run_filter_ablation()
    elapsed = round(time.perf_counter() - t0, 2)

    # Save tidy CSV
    csv_path = RESULTS_DIR / "dsp_ablation.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(jitter_rows[0].keys()))
        writer.writeheader()
        writer.writerows(jitter_rows)

    # Build structured JSON with honest architectural notes
    notes = [
        "Slow beacons (T=30s, f_true=0.0333 Hz) fall below Lomb-Scargle's hard-coded lower bound (0.05 Hz in core/dsp_engine.py) and Rayleigh Z's lower bound (0.08 Hz in core/scorer.py), and exceed the 12.0s autocorrelation cap.",
        "core/dsp_engine.py::analyze_signal() computes Welch, FFT, and Lomb-Scargle in one pass but sets top-level pmr_db and spectral_entropy from Welch PSD; this study uses estimator_dsp_view() to score each estimator using its own computed spectrum.",
        "Filter ablation evaluates both the isolated signal-path contribution (timestamps=None, fixed iat_cv=0.22) and a real multiplexed packet stream to avoid conflating packet-level timestamp jitter with waveform filtering.",
        "beacon_band_snr_db / snr_gain_db compares peak power in [f_true +/- 0.08 Hz] against the full-spectrum (0-5 Hz) non-DC Welch median. Because the 0.08-1.50 Hz passband covers ~28% of bins and ~72% sit in the attenuated stopband, the ~+50 dB gain (including on clean_control) reflects out-of-band stopband rejection rather than pure in-band SNR gain.",
    ]

    payload = {
        "metadata": {
            "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "seed": SEED,
            "n_trials_per_cell": N_TRIALS,
            "elapsed_sec": elapsed,
            "python_version": sys.version.split()[0],
            "thresholds": {
                "p_score_warning": P_SCORE_WARNING,
                "p_score_critical": P_SCORE_CRITICAL,
                "min_packets_for_scoring": MIN_PACKETS_FOR_SCORING,
            },
            "exp1_config": {
                "fs": FS,
                "window_sec": EXP1_WINDOW_SEC,
                "nperseg": EXP1_NPERSEG,
                "noverlap": EXP1_NOVERLAP,
                "macro_window_sec": EXP1_MACRO_WINDOW_SEC,
                "macro_nperseg": EXP1_MACRO_NPERSEG,
                "macro_noverlap": EXP1_MACRO_NOVERLAP,
                "periods_sec": list(PERIODS_SEC),
                "jitter_ratios": list(JITTER_RATIOS),
                "estimators": list(ESTIMATORS),
            },
            "exp2_config": {
                "fs": FS,
                "window_sec": EXP2_WINDOW_SEC,
                "nperseg": EXP2_NPERSEG,
                "noverlap": EXP2_NOVERLAP,
                "periods_sec": list(EXP2_PERIODS_SEC),
                "jitter_ratio": EXP2_JITTER,
                "filter_on": {"type": "bandpass", "low_cut": 0.08, "high_cut": 1.5, "order": 4},
                "scenarios": list(EXP2_SCENARIOS),
            },
        },
        "normal_baseline_summary": normal_summary,
        "jitter_sweep": jitter_rows,
        "filter_ablation": filter_rows,
        "engineering_notes": notes,
    }

    json_path = RESULTS_DIR / "dsp_ablation.json"
    with json_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    jitter_png = MEDIA_DIR / "bench-jitter-ablation.png"
    filter_png = MEDIA_DIR / "bench-filter-ablation.png"
    plot_jitter_ablation(jitter_rows, normal_summary, jitter_png)
    plot_filter_ablation(filter_rows, filter_png)

    # Print concise verified summary tables
    print(f"\nCompleted DSP ablation in {elapsed:.2f}s")
    print(f"  CSV:   {csv_path.relative_to(REPO_ROOT)}")
    print(f"  JSON:  {json_path.relative_to(REPO_ROOT)}")
    print(f"  Chart: {jitter_png.relative_to(REPO_ROOT)}")
    print(f"  Chart: {filter_png.relative_to(REPO_ROOT)}")

    print("\n--- Normal / Bursty Baseline FPR (across all Exp 1 trials) ---")
    for est, stats in normal_summary["by_estimator"].items():
        print(
            f"  {est:13s} | n={stats['n_flows']:5d} | mean P={stats['mean_p_score']:5.2f} "
            f"| p95 P={stats['p95_p_score']:5.2f} | FPR@Warn={stats['fpr_warning_pct']:5.2f}% "
            f"| FPR@Crit={stats['fpr_critical_pct']:5.2f}%"
        )

    print("\n--- Filter Ablation Summary (T=2.0s, 20% jitter) ---")
    for scen in EXP2_SCENARIOS:
        off = next(r for r in filter_rows if r["period_sec"] == 2.0 and r["scenario"] == scen and r["filter_state"] == "off")
        on = next(r for r in filter_rows if r["period_sec"] == 2.0 and r["scenario"] == scen and r["filter_state"] == "on")
        print(
            f"  {scen:26s} | SNR: {off['beacon_band_snr_db']:5.1f} -> {on['beacon_band_snr_db']:5.1f} dB ({on['snr_gain_db']:+5.1f}) "
            f"| FreqRec: {off['freq_recovery_rate_pct']:5.1f}% -> {on['freq_recovery_rate_pct']:5.1f}% "
            f"| SigP: {off['signal_p_score']:5.1f} -> {on['signal_p_score']:5.1f}"
        )


if __name__ == "__main__":
    main()
