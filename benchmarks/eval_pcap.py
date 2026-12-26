"""Real-world PCAP evaluation harness for Spectral NetGuard.

Parses .pcap / .pcapng files using core.capture.parse_pcap_bytes(), profiles
wall-clock time, packets/sec, and peak memory, scores every flow via the real
FlowTracker -> resample_series -> analyze_signal -> score_flow pipeline across
sliding windows (chunked at MAX_ACTIVE_FLOWS so large captures never silently
evict flows), and evaluates predictions against either:

  1. JSON manifest (e.g., Malware-Traffic-Analysis exercises)
  2. Stratosphere CTU-13 .binetflow CSV

Run `--self-test` to validate metric calculation using a temporary synthetic
capture clearly labeled SYNTHETIC_SANITY_CHECK.
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import json
import math
import os
import sys
import tempfile
import time
import tracemalloc
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from config import (  # noqa: E402
    DEFAULT_FS,
    MAX_ACTIVE_FLOWS,
    MIN_PACKETS_FOR_SCORING,
    P_SCORE_CRITICAL,
    P_SCORE_WARNING,
)
from core.capture import PacketEvent, build_sample_pcap_bytes, parse_pcap_bytes  # noqa: E402
from core.dsp_engine import DSPConfig, analyze_signal  # noqa: E402
from core.flow_tracker import FlowTracker, make_flow_id, resample_series  # noqa: E402
from core.scorer import score_flow  # noqa: E402

PALETTE = {
    "fig_bg": "#090d16",
    "ax_bg": "#0d1322",
    "spine": "#27365a",
    "text": "#f0f6fc",
    "text_sec": "#b6c8e4",
    "text_muted": "#849bc0",
    "cyan": "#8ceaef",
    "amber": "#f5b942",
    "crimson": "#ff6b70",
}

_LABEL_PRIORITY = {"malicious": 3, "normal": 2, "background": 1, "unlabeled": 0}


# ---------------------------------------------------------------------------
# Process RSS helper (Windows ctypes + POSIX resource fallback)
# ---------------------------------------------------------------------------
def get_process_rss_mib() -> float:
    """Return current process Resident Set Size (Working Set) in MiB."""
    if sys.platform == "win32":
        try:
            from ctypes import wintypes

            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

            pmc = _PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            handle = k32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                return round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
            # Fallback to K32GetProcessMemoryInfo (Windows 7+ exported in kernel32)
            k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
            k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            if k32.K32GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                return round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
        except Exception:
            return 0.0
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes, Linux reports KiB
        divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
        return round(usage / divisor, 2)
    except Exception:
        return 0.0


# ---------------------------------------------------------------------------
# Label Loading & Matching
# ---------------------------------------------------------------------------
def _normalize_proto(raw: str) -> str:
    p = (raw or "").strip().upper()
    if p in ("TCP", "UDP", "ICMP"):
        return p
    if p == "6":
        return "TCP"
    if p == "17":
        return "UDP"
    if p == "1":
        return "ICMP"
    return p or "OTHER"


def _parse_port(raw: object) -> int:
    s = str(raw or "").strip()
    if not s:
        return 0
    try:
        return int(s, 0)  # handles decimal and hex (e.g. 0x0050)
    except ValueError:
        return 0


def load_json_manifest(path: Path) -> dict:
    """Load an MTA-style JSON ground-truth manifest."""
    data = json.loads(path.read_text(encoding="utf-8"))
    endpoints = set()
    for ep in data.get("c2_endpoints", []):
        if isinstance(ep, dict) and ep.get("dst_ip"):
            proto = _normalize_proto(str(ep.get("protocol", "TCP")))
            port = _parse_port(ep.get("dst_port", 0))
            endpoints.add((str(ep["dst_ip"]).strip(), port, proto))
    return {
        "format": "json",
        "name": str(data.get("name", path.stem)),
        "source_url": str(data.get("source_url", "")),
        "notes": str(data.get("notes", "")),
        "infected_hosts": {str(x).strip() for x in data.get("infected_hosts", [])},
        "c2_ips": {str(x).strip() for x in data.get("c2_ips", [])},
        "c2_endpoints": endpoints,
        "malicious_flows": {str(x).strip() for x in data.get("malicious_flows", [])},
        "attackers": {str(x).strip() for x in data.get("attackers", [])},
        "benign_ignore_ips": {str(x).strip() for x in data.get("benign_ignore_ips", [])},
    }


def _classify_binetflow_label(raw_label: str) -> str:
    low = (raw_label or "").lower()
    if "botnet" in low or "c&c" in low or "cc" == low.strip():
        return "malicious"
    if "normal" in low:
        return "normal"
    if "background" in low:
        return "background"
    return "unlabeled"


def load_binetflow_labels(path: Path) -> dict:
    """Load Stratosphere CTU-13 .binetflow CSV labels keyed by normalized 5-tuple."""
    flow_labels: Dict[str, str] = {}
    row_counts = {"malicious": 0, "normal": 0, "background": 0, "unlabeled": 0}
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for raw_row in reader:
            row = {str(k).strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}
            src_ip = row.get("srcaddr", "")
            dst_ip = row.get("dstaddr", "")
            if not src_ip or not dst_ip:
                continue
            proto = _normalize_proto(row.get("proto", ""))
            dport = _parse_port(row.get("dport", 0))
            label = _classify_binetflow_label(row.get("label", ""))
            row_counts[label] += 1
            fid = make_flow_id(src_ip, dst_ip, dport, proto)
            prev = flow_labels.get(fid)
            if prev is None or _LABEL_PRIORITY[label] > _LABEL_PRIORITY[prev]:
                flow_labels[fid] = label
    return {
        "format": "binetflow",
        "name": path.stem,
        "flow_labels": flow_labels,
        "row_counts": row_counts,
    }


def load_labels(path: Path, label_format: str = "auto") -> dict:
    fmt = (label_format or "auto").lower()
    if fmt == "auto":
        suf = path.suffix.lower()
        if suf == ".json":
            fmt = "json"
        elif suf in (".binetflow", ".csv"):
            fmt = "binetflow"
        else:
            raise ValueError(f"Cannot infer label format from {path.name}; pass --label-format json|binetflow.")
    if fmt == "json":
        return load_json_manifest(path)
    if fmt == "binetflow":
        return load_binetflow_labels(path)
    raise ValueError(f"Unsupported label format: {label_format!r}")


def label_flow(flow_entry: dict, labels_spec: dict) -> str:
    """Map an evaluated flow record to malicious | normal | background | unlabeled."""
    fmt = labels_spec["format"]
    if fmt == "binetflow":
        return labels_spec["flow_labels"].get(flow_entry["flow_id"], "unlabeled")

    fid = flow_entry["flow_id"]
    src = flow_entry["src_ip"]
    dst = flow_entry["dst_ip"]
    dport = int(flow_entry["dst_port"])
    proto = flow_entry["protocol"]

    if fid in labels_spec["malicious_flows"]:
        return "malicious"
    if src in labels_spec["attackers"]:
        return "malicious"
    if (dst, dport, proto) in labels_spec["c2_endpoints"]:
        return "malicious"
    if (src in labels_spec["infected_hosts"] and dst in labels_spec["c2_ips"]) or (
        dst in labels_spec["infected_hosts"] and src in labels_spec["c2_ips"]
    ):
        return "malicious"
    if src in labels_spec["benign_ignore_ips"] or dst in labels_spec["benign_ignore_ips"]:
        return "background"
    return "normal"


# ---------------------------------------------------------------------------
# Metrics Computation
# ---------------------------------------------------------------------------
def compute_binary_metrics(records: List[dict], threshold: float, include_background_as_normal: bool = False) -> dict:
    """Compute TP, FP, TN, FN, Precision, Recall, F1, FPR cleanly with zero-division safety."""
    tp = fp = tn = fn = 0
    excluded_bg = 0
    excluded_unlabeled = 0

    for r in records:
        gt = r["ground_truth"]
        if gt == "unlabeled":
            excluded_unlabeled += 1
            continue
        if gt == "background" and not include_background_as_normal:
            excluded_bg += 1
            continue
        is_pos_gt = gt == "malicious"
        is_pos_pred = (float(r["p_score"]) >= threshold) or bool(r["is_syn_flood"])
        if is_pos_gt and is_pos_pred:
            tp += 1
        elif (not is_pos_gt) and is_pos_pred:
            fp += 1
        elif is_pos_gt and (not is_pos_pred):
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "threshold": round(float(threshold), 2),
        "include_background_as_normal": include_background_as_normal,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "excluded_background": excluded_bg,
        "excluded_unlabeled": excluded_unlabeled,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


# ---------------------------------------------------------------------------
# Sliding-Window Evaluation via Real Project Modules
# ---------------------------------------------------------------------------
def evaluate_packets(
    packets: List[PacketEvent],
    labels_spec: dict,
    dsp_config: DSPConfig,
    window_sec: float = 60.0,
    step_sec: float = 30.0,
    threshold: float = P_SCORE_CRITICAL,
) -> Tuple[List[dict], dict]:
    """Score every flow across sliding windows using chunked FlowTrackers (no silent eviction)."""
    if not packets:
        raise ValueError("Packet list is empty.")

    cfg = dsp_config.normalized()
    start_ts = packets[0].timestamp
    end_ts = packets[-1].timestamp
    duration = max(end_ts - start_ts, 0.0)

    if duration <= window_sec:
        win_ends = [end_ts]
    else:
        win_ends = []
        cur = start_ts + window_sec
        while cur < end_ts:
            win_ends.append(cur)
            cur += max(step_sec, 1.0)
        win_ends.append(end_ts)

    best_by_flow: Dict[str, dict] = {}
    max_flows_in_window = 0

    for w_end in win_ends:
        w_start = w_end - window_sec
        # Bucket window packets by flow_id so we can chunk <= MAX_ACTIVE_FLOWS per FlowTracker
        grouped: Dict[str, List[PacketEvent]] = defaultdict(list)
        for p in packets:
            if w_start <= p.timestamp <= w_end:
                fid = make_flow_id(p.src_ip, p.dst_ip, p.dst_port, p.protocol)
                grouped[fid].append(p)

        flow_ids = list(grouped.keys())
        max_flows_in_window = max(max_flows_in_window, len(flow_ids))

        for i in range(0, len(flow_ids), MAX_ACTIVE_FLOWS):
            chunk_ids = flow_ids[i : i + MAX_ACTIVE_FLOWS]
            tracker = FlowTracker()
            for fid in chunk_ids:
                tracker.ingest_batch(grouped[fid])
            snaps = tracker.get_all_flow_snapshots(window_sec=window_sec, end_time=w_end)

            for snap in snaps:
                ts_arr = snap["timestamps"]
                sz_arr = snap["sizes"]
                if ts_arr.size >= 4:
                    _t_rel, sig = resample_series(
                        ts_arr,
                        sz_arr,
                        fs=cfg.fs,
                        window_sec=window_sec,
                        end_time=w_end,
                        metric=cfg.signal_metric,
                    )
                    dsp_res = analyze_signal(
                        sig,
                        fs=cfg.fs,
                        event_times=ts_arr,
                        event_values=sz_arr,
                        config=cfg,
                        include_stft=False,
                    )
                else:
                    dsp_res = {
                        "spectral_entropy": 1.0,
                        "dominant_freq": 0.0,
                        "dominant_period_sec": 0.0,
                        "pmr_db": 0.0,
                        "autocorr": {"peak_lag": 0.0, "peak_val": 0.0},
                    }

                sc = score_flow(
                    snap,
                    dsp_res,
                    p_warning=P_SCORE_WARNING,
                    p_critical=threshold,
                    min_packets=MIN_PACKETS_FOR_SCORING,
                )
                rank = (1 if sc["is_syn_flood"] else 0, max(sc["p_score"], sc["ddos_score"]), snap["packet_count"])
                fid = snap["flow_id"]
                existing = best_by_flow.get(fid)
                if existing is None or rank > existing["_rank"]:
                    best_by_flow[fid] = {
                        "_rank": rank,
                        "flow_id": fid,
                        "src_ip": snap["src_ip"],
                        "dst_ip": snap["dst_ip"],
                        "dst_port": snap["dst_port"],
                        "protocol": snap["protocol"],
                        "packet_count": snap["packet_count"],
                        "total_packets": snap["total_packets"],
                        "iat_cv": snap["iat_cv"],
                        "dominant_freq": dsp_res["dominant_freq"],
                        "spectral_entropy": dsp_res["spectral_entropy"],
                        "pmr_db": dsp_res["pmr_db"],
                        "p_score": sc["p_score"],
                        "ddos_score": sc["ddos_score"],
                        "is_syn_flood": sc["is_syn_flood"],
                        "classification": sc["classification"],
                        "severity": sc["severity"],
                        "factors": sc["factors"],
                        "window_end_offset_sec": round(w_end - start_ts, 2),
                    }

    records: List[dict] = []
    for rec in best_by_flow.values():
        rec.pop("_rank", None)
        rec["ground_truth"] = label_flow(rec, labels_spec)
        rec["pred_critical"] = bool((rec["p_score"] >= threshold) or rec["is_syn_flood"])
        rec["pred_warning"] = bool((rec["p_score"] >= P_SCORE_WARNING) or rec["is_syn_flood"])
        records.append(rec)

    records.sort(key=lambda r: (r["pred_critical"], max(r["p_score"], r["ddos_score"]), r["packet_count"]), reverse=True)

    meta = {
        "capture_duration_sec": round(duration, 2),
        "windows_evaluated": len(win_ends),
        "unique_flows_evaluated": len(records),
        "max_flows_in_single_window": max_flows_in_window,
        "exceeded_live_max_active_flows": max_flows_in_window > MAX_ACTIVE_FLOWS,
        "live_max_active_flows": MAX_ACTIVE_FLOWS,
    }
    return records, meta


# ---------------------------------------------------------------------------
# Confusion Matrix Plot
# ---------------------------------------------------------------------------
def plot_confusion_matrix(
    metrics: dict,
    title: str,
    out_path: Path,
    synthetic: bool = False,
) -> None:
    mat = np.array([[metrics["tp"], metrics["fn"]], [metrics["fp"], metrics["tn"]]], dtype=np.int64)
    fig, ax = plt.subplots(figsize=(6.4, 5.2), dpi=160, facecolor=PALETTE["fig_bg"])
    ax.set_facecolor(PALETTE["ax_bg"])

    im = ax.imshow(mat, cmap="PuBuGn", vmin=0, vmax=max(int(mat.max()), 1))
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred Malicious", "Pred Normal"], color=PALETTE["text_sec"], fontsize=9.5, fontweight="bold")
    ax.set_yticklabels(["Actual Malicious", "Actual Normal"], color=PALETTE["text_sec"], fontsize=9.5, fontweight="bold")
    for spine in ax.spines.values():
        spine.set_color(PALETTE["spine"])
        spine.set_linewidth(1.0)

    labels = [["TP", "FN"], ["FP", "TN"]]
    vmax = max(int(mat.max()), 1)
    for r in range(2):
        for c in range(2):
            val = int(mat[r, c])
            txt_color = "#090d16" if val > vmax * 0.55 else PALETTE["text"]
            ax.text(c, r, f"{labels[r][c]}\n{val}", ha="center", va="center", color=txt_color, fontsize=14, fontweight="bold")

    ax.set_title(title, color=PALETTE["text"], fontsize=11.5, fontweight="bold", pad=14)
    fig.text(
        0.5,
        0.04,
        f"P={metrics['precision']:.3f}  R={metrics['recall']:.3f}  F1={metrics['f1']:.3f}  FPR={metrics['fpr']:.3f}  (thr={metrics['threshold']:.0f})",
        ha="center",
        color=PALETTE["cyan"],
        fontsize=9.2,
        fontweight="bold",
    )
    if synthetic:
        fig.text(
            0.5,
            0.96,
            "SYNTHETIC SANITY CHECK — NOT REAL-WORLD DATA",
            ha="center",
            va="top",
            color=PALETTE["amber"],
            fontsize=10.5,
            fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.25", facecolor="#2b1e08", edgecolor=PALETTE["amber"], linewidth=1.0),
        )
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.tick_params(colors=PALETTE["text_muted"], labelsize=8)
    cbar.outline.set_edgecolor(PALETTE["spine"])

    fig.subplots_adjust(left=0.22, right=0.88, top=0.83 if synthetic else 0.88, bottom=0.14)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, facecolor=PALETTE["fig_bg"])
    plt.close(fig)


# ---------------------------------------------------------------------------
# End-to-End Evaluation Runner
# ---------------------------------------------------------------------------
def run_evaluation(
    pcap_path: Path,
    labels_path: Path,
    out_dir: Path,
    *,
    label_format: str = "auto",
    window_sec: float = 60.0,
    step_sec: float = 30.0,
    method: str = "welch",
    filter_type: str = "none",
    threshold: float = P_SCORE_CRITICAL,
    tag: Optional[str] = None,
    synthetic: bool = False,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    run_tag = tag or pcap_path.stem
    labels_spec = load_labels(labels_path, label_format=label_format)

    tracemalloc.start()
    t_parse_start = time.perf_counter()
    raw_bytes = pcap_path.read_bytes()
    packets = parse_pcap_bytes(raw_bytes)
    parse_sec = time.perf_counter() - t_parse_start

    dsp_cfg = DSPConfig(
        fs=DEFAULT_FS,
        window_sec=window_sec,
        spectrum_method=method,
        filter_type=filter_type,
    ).normalized()

    t_eval_start = time.perf_counter()
    records, eval_meta = evaluate_packets(
        packets,
        labels_spec,
        dsp_cfg,
        window_sec=window_sec,
        step_sec=step_sec,
        threshold=threshold,
    )
    eval_sec = time.perf_counter() - t_eval_start
    _cur_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_sec = parse_sec + eval_sec
    rss_mib = get_process_rss_mib()
    file_size_mb = len(raw_bytes) / (1024.0 * 1024.0)

    metrics_primary = compute_binary_metrics(records, threshold=threshold, include_background_as_normal=False)
    metrics_warning = compute_binary_metrics(records, threshold=P_SCORE_WARNING, include_background_as_normal=False)
    metrics_with_bg = compute_binary_metrics(records, threshold=threshold, include_background_as_normal=True)

    gt_counts = defaultdict(int)
    for r in records:
        gt_counts[r["ground_truth"]] += 1

    false_negatives = sorted(
        [r for r in records if r["ground_truth"] == "malicious" and not r["pred_critical"]],
        key=lambda r: max(r["p_score"], r["ddos_score"]),
        reverse=True,
    )[:10]
    false_positives = sorted(
        [r for r in records if r["ground_truth"] == "normal" and r["pred_critical"]],
        key=lambda r: max(r["p_score"], r["ddos_score"]),
        reverse=True,
    )[:10]

    # Save per-flow predictions CSV
    csv_path = out_dir / f"{run_tag}_predictions.csv"
    fieldnames = [
        "flow_id", "src_ip", "dst_ip", "dst_port", "protocol",
        "ground_truth", "pred_critical", "pred_warning",
        "classification", "severity", "p_score", "ddos_score", "is_syn_flood",
        "dominant_freq", "spectral_entropy", "pmr_db", "iat_cv",
        "packet_count", "total_packets", "window_end_offset_sec",
        "factor_iat", "factor_prominence", "factor_entropy", "factor_autocorr", "factor_rayleigh_z",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            fac = r.get("factors", {})
            writer.writerow(
                {
                    "flow_id": r["flow_id"],
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "dst_port": r["dst_port"],
                    "protocol": r["protocol"],
                    "ground_truth": r["ground_truth"],
                    "pred_critical": r["pred_critical"],
                    "pred_warning": r["pred_warning"],
                    "classification": r["classification"],
                    "severity": r["severity"],
                    "p_score": r["p_score"],
                    "ddos_score": r["ddos_score"],
                    "is_syn_flood": r["is_syn_flood"],
                    "dominant_freq": r["dominant_freq"],
                    "spectral_entropy": r["spectral_entropy"],
                    "pmr_db": r["pmr_db"],
                    "iat_cv": r["iat_cv"],
                    "packet_count": r["packet_count"],
                    "total_packets": r["total_packets"],
                    "window_end_offset_sec": r["window_end_offset_sec"],
                    "factor_iat": fac.get("iat_regularity", 0.0),
                    "factor_prominence": fac.get("prominence", 0.0),
                    "factor_entropy": fac.get("entropy", 0.0),
                    "factor_autocorr": fac.get("autocorr", 0.0),
                    "factor_rayleigh_z": fac.get("rayleigh_z", 0.0),
                }
            )

    cm_path = out_dir / f"{run_tag}_confusion_matrix.png"
    plot_confusion_matrix(
        metrics_primary,
        title=f"{run_tag} ({method}, filter={filter_type})",
        out_path=cm_path,
        synthetic=synthetic,
    )

    summary = {
        "synthetic_sanity_check": synthetic,
        "tag": run_tag,
        "pcap_name": pcap_path.name,
        "labels_name": labels_path.name,
        "label_format": labels_spec["format"],
        "dsp_config": dsp_cfg.to_dict(),
        "window_sec": window_sec,
        "step_sec": step_sec,
        "performance": {
            "file_size_mb": round(file_size_mb, 3),
            "packet_count": len(packets),
            "parse_sec": round(parse_sec, 4),
            "parse_pps": round(len(packets) / max(parse_sec, 1e-6), 1),
            "eval_sec": round(eval_sec, 4),
            "total_sec": round(total_sec, 4),
            "overall_pps": round(len(packets) / max(total_sec, 1e-6), 1),
            "tracemalloc_peak_mib": round(peak_mem / (1024.0 * 1024.0), 2),
            "rss_mib": rss_mib,
        },
        "window_stats": eval_meta,
        "ground_truth_counts": dict(gt_counts),
        "metrics_primary": metrics_primary,
        "metrics_warning": metrics_warning,
        "metrics_normal_plus_background": metrics_with_bg,
        "top_false_negatives": false_negatives,
        "top_false_positives": false_positives,
        "outputs": {
            "predictions_csv": str(csv_path),
            "confusion_matrix_png": str(cm_path),
        },
    }

    json_path = out_dir / f"{run_tag}_summary.json"
    summary["outputs"]["summary_json"] = str(json_path)
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _print_summary(summary: dict) -> None:
    banner = " [SYNTHETIC_SANITY_CHECK]" if summary["synthetic_sanity_check"] else ""
    print(f"\n=== PCAP Evaluation: {summary['tag']}{banner} ===")
    p = summary["performance"]
    print(
        f"  Packets: {p['packet_count']} ({p['file_size_mb']:.3f} MB) | "
        f"Parse: {p['parse_sec']:.4f}s ({p['parse_pps']:.0f} pkt/s) | "
        f"Eval: {p['eval_sec']:.4f}s | Overall: {p['overall_pps']:.0f} pkt/s"
    )
    print(f"  Memory: tracemalloc peak={p['tracemalloc_peak_mib']:.2f} MiB | RSS peak={p['rss_mib']:.2f} MiB")
    ws = summary["window_stats"]
    print(
        f"  Windows: {ws['windows_evaluated']} | Unique flows: {ws['unique_flows_evaluated']} | "
        f"Max flows/window: {ws['max_flows_in_single_window']} "
        f"(exceeded live MAX_ACTIVE_FLOWS={ws['live_max_active_flows']}: {ws['exceeded_live_max_active_flows']})"
    )
    print(f"  Ground-truth counts: {summary['ground_truth_counts']}")
    m = summary["metrics_primary"]
    print(
        f"  Primary (thr={m['threshold']:.0f}): TP={m['tp']} FP={m['fp']} TN={m['tn']} FN={m['fn']} | "
        f"P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} FPR={m['fpr']:.4f} "
        f"(excluded bg={m['excluded_background']}, unlabeled={m['excluded_unlabeled']})"
    )
    mw = summary["metrics_warning"]
    print(
        f"  Warning (thr={mw['threshold']:.0f}): TP={mw['tp']} FP={mw['fp']} TN={mw['tn']} FN={mw['fn']} | "
        f"P={mw['precision']:.4f} R={mw['recall']:.4f} F1={mw['f1']:.4f} FPR={mw['fpr']:.4f}"
    )


def run_self_test(out_dir: Optional[Path] = None) -> Tuple[dict, dict]:
    """Run synthetic sanity check verifying JSON manifest and CTU-13 .binetflow paths."""
    with tempfile.TemporaryDirectory(prefix="netguard_selftest_") as tmp:
        tmp_path = Path(tmp)
        pcap_bytes = build_sample_pcap_bytes(duration_sec=60.0, seed=42)
        pcap_file = tmp_path / "synthetic_mixed.pcap"
        pcap_file.write_bytes(pcap_bytes)

        # 1. Synthetic JSON manifest matching build_sample_pcap_bytes()
        manifest = {
            "name": "SYNTHETIC_SANITY_CHECK_JSON",
            "notes": "Auto-generated fixture from core.capture.build_sample_pcap_bytes(seed=42). NOT real-world data.",
            "infected_hosts": ["10.20.4.18", "10.20.4.22"],
            "c2_ips": ["185.220.101.42"],
            "attackers": ["198.51.100.77"],
            "benign_ignore_ips": ["10.20.4.31"],
        }
        manifest_file = tmp_path / "synthetic_manifest.json"
        manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        # 2. Synthetic CTU-13 .binetflow CSV matching packets parsed from the fixture
        pkts = parse_pcap_bytes(pcap_bytes)
        seen_fids = set()
        bnet_file = tmp_path / "synthetic_capture.binetflow"
        with bnet_file.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                ["StartTime", "Dur", "Proto", "SrcAddr", "Sport", "Dir", "DstAddr", "Dport", "State", "sTos", "dTos", "TotPkts", "TotBytes", "SrcBytes", "Label"]
            )
            for p in pkts:
                fid = make_flow_id(p.src_ip, p.dst_ip, p.dst_port, p.protocol)
                if fid in seen_fids:
                    continue
                seen_fids.add(fid)
                if p.dst_ip == "185.220.101.42":
                    lbl = "flow=From-Botnet-V42-C&C"
                elif p.src_ip == "198.51.100.77":
                    lbl = "flow=From-Botnet-SYN-Flood"
                elif p.src_ip == "10.20.4.31":
                    lbl = "flow=Background-UDP"
                else:
                    lbl = "flow=To-Normal-Web"
                writer.writerow(
                    ["2026/01/01 00:00:00.000000", "60.0", p.protocol.lower(), p.src_ip, p.src_port, "->", p.dst_ip, p.dst_port, "PA", "0", "0", "10", "1000", "500", lbl]
                )

        target_out = out_dir if out_dir is not None else (tmp_path / "out")
        res_json = run_evaluation(
            pcap_file, manifest_file, target_out,
            label_format="json", window_sec=60.0, step_sec=30.0,
            tag="SYNTHETIC_SANITY_CHECK_json", synthetic=True,
        )
        res_bnet = run_evaluation(
            pcap_file, bnet_file, target_out,
            label_format="binetflow", window_sec=60.0, step_sec=30.0,
            tag="SYNTHETIC_SANITY_CHECK_binetflow", synthetic=True,
        )

        # Sanity assertions (finite metrics, both malicious and normal flows observed)
        for res in (res_json, res_bnet):
            m = res["metrics_primary"]
            assert m["tp"] + m["fn"] >= 2, f"Expected >=2 malicious flows, got {m}"
            assert m["fp"] + m["tn"] >= 1, f"Expected >=1 normal flows, got {m}"
            assert m["excluded_background"] >= 1, f"Expected background separation, got {m}"
            for k in ("precision", "recall", "f1", "fpr"):
                assert 0.0 <= m[k] <= 1.0 and math.isfinite(m[k])

        _print_summary(res_json)
        _print_summary(res_bnet)
        print("\nSELF-TEST PASSED (SYNTHETIC_SANITY_CHECK only — do NOT cite as real-world PCAP performance).")
        return res_json, res_bnet


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Spectral NetGuard real-world PCAP evaluation harness.")
    parser.add_argument("--pcap", type=Path, help="Path to .pcap or .pcapng capture file.")
    parser.add_argument("--labels", type=Path, help="Path to ground-truth JSON manifest or CTU-13 .binetflow CSV.")
    parser.add_argument("--out", type=Path, default=None, help="Output directory (defaults to benchmarks/results).")
    parser.add_argument("--label-format", choices=("auto", "json", "binetflow"), default="auto")
    parser.add_argument("--window-sec", type=float, default=60.0)
    parser.add_argument("--step-sec", type=float, default=30.0)
    parser.add_argument("--method", choices=("welch", "fft", "lomb_scargle"), default="welch")
    parser.add_argument("--filter", dest="filter_type", choices=("none", "bandpass", "lowpass", "highpass"), default="none")
    parser.add_argument("--threshold", type=float, default=P_SCORE_CRITICAL)
    parser.add_argument("--tag", type=str, default=None)
    parser.add_argument("--self-test", action="store_true", help="Run synthetic sanity check (no real PCAP required).")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        run_self_test(out_dir=args.out)
        return 0

    if not args.pcap or not args.labels:
        print("Error: --pcap and --labels are required unless --self-test is passed.", file=sys.stderr)
        return 2
    if not args.pcap.exists():
        print(f"Error: PCAP not found: {args.pcap}", file=sys.stderr)
        return 2
    if not args.labels.exists():
        print(f"Error: Labels file not found: {args.labels}", file=sys.stderr)
        return 2

    out_dir = args.out if args.out is not None else (REPO_ROOT / "benchmarks" / "results")
    summary = run_evaluation(
        args.pcap,
        args.labels,
        out_dir,
        label_format=args.label_format,
        window_sec=args.window_sec,
        step_sec=args.step_sec,
        method=args.method,
        filter_type=args.filter_type,
        threshold=args.threshold,
        tag=args.tag,
        synthetic=False,
    )
    _print_summary(summary)
    print(f"  Saved predictions: {summary['outputs']['predictions_csv']}")
    print(f"  Saved summary:     {summary['outputs']['summary_json']}")
    print(f"  Saved matrix PNG:  {summary['outputs']['confusion_matrix_png']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
