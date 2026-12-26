"""Multi-factor periodicity scoring (P-Score), DDoS SYN flood classification, and DBSCAN clustering."""

from __future__ import annotations

import math
from typing import Dict, List, Optional

import numpy as np

from config import (
    DBSCAN_EPS,
    DBSCAN_MIN_SAMPLES,
    MIN_PACKETS_FOR_SCORING,
    P_SCORE_CRITICAL,
    P_SCORE_WARNING,
    SYN_ACK_RATIO_THRESHOLD,
    SYN_FLOOD_RATE_THRESHOLD,
)

try:
    from sklearn.cluster import DBSCAN as SklearnDBSCAN  # type: ignore

    HAS_SKLEARN = True
except Exception:
    HAS_SKLEARN = False
    SklearnDBSCAN = None


def _clip01(value: float) -> float:
    return float(max(0.0, min(1.0, value)))


def _jitter_tolerant_periodicity(timestamps: np.ndarray, fs: float = 10.0) -> dict:
    """Compute Rayleigh phase-coherence Z and jitter-smoothed arrival envelope metrics.

    Raw impulse trains sampled at fs=10 Hz have flat comb spectra when jittered.
    Smoothing the binary arrival train with a Gaussian kernel (sigma=0.25s) preserves
    fundamental beacon frequencies (0.05–1.5 Hz) while suppressing delta harmonics
    and coalescing jittered autocorrelation lobes.
    """
    ts = np.asarray(timestamps, dtype=np.float64)
    if ts.size < 4:
        return {"rayleigh_z": 0.0, "rayleigh_freq": 0.0, "env_entropy": 1.0, "env_acf_peak": 0.0}

    ts = np.sort(ts)
    t0 = ts - float(ts[0])
    duration = float(t0[-1])

    # 1. Rayleigh Z statistic on pure arrival times (two-zone grid resolves slow beacons down to 0.015 Hz)
    r_f_min = 0.015 if duration >= 120.0 else (0.025 if duration >= 45.0 else 0.05)
    freqs = np.concatenate([
        np.linspace(r_f_min, 0.15, 90, endpoint=False),
        np.linspace(0.15, 2.0, 170),
    ])
    phase = (2.0 * math.pi * freqs)[:, None] * t0[None, :]
    c_sum = np.sum(np.cos(phase), axis=1)
    s_sum = np.sum(np.sin(phase), axis=1)
    rayleigh = (c_sum * c_sum + s_sum * s_sum) / float(ts.size)
    r_idx = int(np.argmax(rayleigh))
    rayleigh_z = float(rayleigh[r_idx])
    rayleigh_freq = float(freqs[r_idx])

    if duration < 2.0:
        return {"rayleigh_z": rayleigh_z, "rayleigh_freq": rayleigh_freq, "env_entropy": 1.0, "env_acf_peak": 0.0}

    # 2. Gaussian-smoothed arrival envelope over the flow's full observed span (supports 300s Macro)
    span = max(duration, 8.0)
    eff_fs = max(4.0, min(max(float(fs), 8.0), 2400.0 / max(span, 1.0)))
    n = min(2400, max(64, int(round(span * eff_fs)) + 1))
    grid = np.zeros(n, dtype=np.float64)
    idx = np.clip(np.round(t0 * eff_fs).astype(np.int64), 0, n - 1)
    np.add.at(grid, idx, 1.0)

    iats = np.diff(t0)
    med_iat = float(np.median(iats[iats > 1e-6])) if np.any(iats > 1e-6) else 1.0
    sigma = min(1.5, max(0.25, 0.05 * med_iat))
    k_half = max(3, int(round(3.0 * sigma * eff_fs)))
    kx = np.arange(-k_half, k_half + 1, dtype=np.float64) / eff_fs
    ker = np.exp(-0.5 * (kx / sigma) ** 2)
    ker /= float(np.sum(ker))
    env = np.convolve(grid, ker, mode="same")
    env = env - float(np.mean(env))

    if float(np.std(env)) < 1e-12:
        return {"rayleigh_z": rayleigh_z, "rayleigh_freq": rayleigh_freq, "env_entropy": 1.0, "env_acf_peak": 0.0}

    # Low-band envelope spectral entropy ([r_f_min, 1.5] Hz)
    spec = np.abs(np.fft.rfft(env * np.hanning(n))) ** 2
    ef = np.fft.rfftfreq(n, d=1.0 / eff_fs)
    mask = (ef >= r_f_min) & (ef <= 1.5)
    if int(np.sum(mask)) >= 4:
        p = spec[mask]
        total = float(np.sum(p))
        if total > 1e-15:
            p = p / total
            p = p[p > 0]
            env_entropy = float(np.clip(-np.sum(p * np.log(p)) / math.log(float(np.sum(mask))), 0.0, 1.0))
        else:
            env_entropy = 1.0
    else:
        env_entropy = 1.0

    # Envelope autocorrelation secondary peak (up to 60s in Macro mode)
    n_fft = 1 << int(math.ceil(math.log2(max(2 * n, 16))))
    sp = np.fft.rfft(env, n=n_fft)
    acf = np.fft.irfft(sp * np.conj(sp), n=n_fft)[:n]
    denom = float(acf[0])
    if denom > 1e-15:
        acf = acf / denom
        zcross = np.where(acf[1:] <= 0.2)[0]
        min_i = max(5, int(zcross[0]) + 1 if zcross.size else 5)
        max_lag_s = min(60.0, max(12.0, span * 0.55))
        max_i = min(int(n * 0.75), int(round(max_lag_s * eff_fs)))
        env_acf_peak = float(max(0.0, np.max(acf[min_i:max_i]))) if max_i > min_i else 0.0
    else:
        env_acf_peak = 0.0

    return {
        "rayleigh_z": rayleigh_z,
        "rayleigh_freq": rayleigh_freq,
        "env_entropy": env_entropy,
        "env_acf_peak": env_acf_peak,
    }


def score_flow(
    flow_stats: dict,
    dsp_result: dict,
    *,
    p_warning: float = P_SCORE_WARNING,
    p_critical: float = P_SCORE_CRITICAL,
    min_packets: int = MIN_PACKETS_FOR_SCORING,
    syn_rate_threshold: float = SYN_FLOOD_RATE_THRESHOLD,
    syn_ack_ratio_threshold: float = SYN_ACK_RATIO_THRESHOLD,
) -> dict:
    """Compute multi-factor P-Score (0..100), SYN flood classification, and severity."""
    packet_count = int(flow_stats.get("packet_count", 0))
    iat_cv = float(flow_stats.get("iat_cv", 1.0))
    flags = flow_stats.get("flags", {})
    syn_rate = float(flags.get("syn_rate_active", flags.get("syn_rate", 0.0)))
    syn_ack_ratio = float(flags.get("syn_ack_ratio", 0.0))

    raw_entropy = float(dsp_result.get("spectral_entropy", 1.0))
    pmr_db = float(dsp_result.get("pmr_db", 0.0))
    raw_acf_peak = float(dsp_result.get("autocorr", {}).get("peak_val", 0.0))

    ts_arr = flow_stats.get("timestamps")
    if ts_arr is not None and len(ts_arr) >= 4:
        jt = _jitter_tolerant_periodicity(ts_arr, fs=float(dsp_result.get("fs", 10.0)))
    else:
        jt = {"rayleigh_z": 0.0, "rayleigh_freq": 0.0, "env_entropy": raw_entropy, "env_acf_peak": raw_acf_peak}

    # 1. IAT regularity (Poisson CV ~ 0.7-1.3 -> ~0; 20-40% jittered C2 CV ~ 0.10-0.25 -> ~1.0)
    iat_regularity = _clip01((0.72 - iat_cv) / 0.50)

    # 2. Spectral prominence (Rayleigh Z excess for jittered arrivals + Welch PMR dB)
    rayleigh_score = _clip01((jt["rayleigh_z"] - 6.0) / 8.0)
    welch_prom = _clip01((pmr_db - 4.0) / 12.0)
    prominence_score = max(rayleigh_score, welch_prom)

    # 3. Entropy concentration (low-band envelope entropy beats raw delta-comb entropy)
    eff_entropy = min(raw_entropy, jt["env_entropy"])
    entropy_score = _clip01((0.83 - eff_entropy) / 0.25)

    # 4. Autocorrelation secondary peak (smoothed envelope preserves jittered lobes)
    eff_acf = max(raw_acf_peak, jt["env_acf_peak"])
    acf_score = _clip01((eff_acf - 0.18) / 0.36)

    raw_p = 100.0 * (
        0.40 * iat_regularity
        + 0.25 * prominence_score
        + 0.15 * entropy_score
        + 0.20 * acf_score
    )
    sample_weight = min(1.0, packet_count / max(float(min_packets), 1.0))
    p_score = float(np.clip(raw_p * sample_weight, 0.0, 100.0))

    # DDoS SYN flood scoring
    syn_rate_norm = _clip01(syn_rate / max(syn_rate_threshold * 1.5, 1.0))
    syn_ratio_norm = _clip01(syn_ack_ratio / max(syn_ack_ratio_threshold * 2.5, 1.0))
    is_syn_flood = (
        flow_stats.get("protocol") == "TCP"
        and int(flags.get("syn_only", 0)) >= 12
        and syn_rate >= syn_rate_threshold
        and syn_ack_ratio >= syn_ack_ratio_threshold
    )
    ddos_score = float(np.clip(100.0 * (0.55 * syn_rate_norm + 0.45 * syn_ratio_norm), 0.0, 100.0))
    if is_syn_flood:
        ddos_score = max(ddos_score, 78.0)

    if is_syn_flood:
        classification = "DDOS_SYN_FLOOD"
        severity = "critical"
    elif p_score >= p_critical and packet_count >= min_packets:
        classification = "C2_BEACON"
        severity = "critical"
    elif p_score >= p_warning and packet_count >= min_packets:
        classification = "BEACON_SUSPECT"
        severity = "warning"
    else:
        classification = "NORMAL"
        severity = "normal"

    return {
        "p_score": round(p_score, 1),
        "ddos_score": round(ddos_score, 1),
        "is_syn_flood": is_syn_flood,
        "classification": classification,
        "severity": severity,
        "factors": {
            "entropy": round(entropy_score * 100.0, 1),
            "prominence": round(prominence_score * 100.0, 1),
            "autocorr": round(acf_score * 100.0, 1),
            "iat_regularity": round(iat_regularity * 100.0, 1),
            "rayleigh_z": round(jt["rayleigh_z"], 2),
            "env_entropy": round(jt["env_entropy"], 3),
            "sample_weight": round(sample_weight, 2),
        },
    }


def _dbscan_numpy(points: np.ndarray, eps: float, min_samples: int) -> np.ndarray:
    """Exact pure-NumPy DBSCAN implementation using Euclidean distance."""
    n = points.shape[0]
    labels = np.full(n, -1, dtype=np.int32)
    if n == 0:
        return labels

    # Pairwise Euclidean distance matrix
    diff = points[:, None, :] - points[None, :, :]
    dist = np.sqrt(np.sum(diff * diff, axis=2))
    visited = np.zeros(n, dtype=bool)
    cluster_id = 0

    for i in range(n):
        if visited[i]:
            continue
        visited[i] = True
        neighbors = np.where(dist[i] <= eps)[0].tolist()
        if len(neighbors) < min_samples:
            labels[i] = -1
            continue

        labels[i] = cluster_id
        queue = list(neighbors)
        q_idx = 0
        while q_idx < len(queue):
            nb = queue[q_idx]
            q_idx += 1
            if not visited[nb]:
                visited[nb] = True
                nb_neighbors = np.where(dist[nb] <= eps)[0].tolist()
                if len(nb_neighbors) >= min_samples:
                    for cand in nb_neighbors:
                        if cand not in queue:
                            queue.append(cand)
            if labels[nb] == -1:
                labels[nb] = cluster_id
        cluster_id += 1

    return labels


def cluster_flows(
    scored_flows: List[dict],
    eps: float = DBSCAN_EPS,
    min_samples: int = DBSCAN_MIN_SAMPLES,
) -> List[dict]:
    """Cluster flows by spectral & behavioral features using DBSCAN."""
    if not scored_flows:
        return []

    if len(scored_flows) < min_samples:
        for f in scored_flows:
            f["cluster_id"] = -1
        return []

    raw_feats = np.array(
        [
            [
                float(f.get("dominant_freq", 0.0)) / 0.30,
                float(f.get("factors", {}).get("env_entropy", f.get("spectral_entropy", 1.0))) / 0.25,
                float(f.get("iat_cv", 1.0)) / 0.35,
                (float(f.get("p_score", 0.0)) / 100.0) / 0.35,
                math.log1p(max(float(f.get("packet_rate", 0.0)), 0.0)) / 0.80,
            ]
            for f in scored_flows
        ],
        dtype=np.float64,
    )

    if HAS_SKLEARN and SklearnDBSCAN is not None:
        labels = SklearnDBSCAN(eps=eps, min_samples=min_samples).fit_predict(raw_feats)
    else:
        labels = _dbscan_numpy(raw_feats, eps=eps, min_samples=min_samples)

    groups: Dict[int, List[dict]] = {}
    for flow, lbl in zip(scored_flows, labels):
        cid = int(lbl)
        flow["cluster_id"] = cid
        if cid >= 0:
            groups.setdefault(cid, []).append(flow)

    summaries: List[dict] = []
    for cid, members in sorted(groups.items()):
        avg_p = float(np.mean([m["p_score"] for m in members]))
        avg_freq = float(np.mean([m["dominant_freq"] for m in members]))
        classes = {m["classification"] for m in members}
        if "DDOS_SYN_FLOOD" in classes:
            label = "Coordinated Flood"
        elif "C2_BEACON" in classes or avg_p >= P_SCORE_CRITICAL:
            label = "Synchronized Beacons"
        elif "BEACON_SUSPECT" in classes or avg_p >= P_SCORE_WARNING:
            label = "Periodic Group"
        else:
            label = "Baseline Traffic"

        summaries.append(
            {
                "cluster_id": cid,
                "label": label,
                "count": len(members),
                "avg_p_score": round(avg_p, 1),
                "avg_freq_hz": round(avg_freq, 3),
                "flow_ids": [m["flow_id"] for m in members],
                "src_ips": sorted({m["src_ip"] for m in members}),
                "dst_ips": sorted({m["dst_ip"] for m in members}),
            }
        )
    summaries.sort(key=lambda c: c["avg_p_score"], reverse=True)
    return summaries
