"""Thread-safe 5-tuple flow tracker with TCP flag accounting and IAT ring buffers."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple

import numpy as np

from config import FLOW_IDLE_TIMEOUT_SEC, FLOW_MAX_EVENTS, GLOBAL_MAX_EVENTS, MAX_ACTIVE_FLOWS
from core.capture import PacketEvent, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN


def make_flow_id(src_ip: str, dst_ip: str, dst_port: int, protocol: str) -> str:
    return f"{src_ip}->{dst_ip}:{dst_port}/{protocol}"


@dataclass
class FlowState:
    """Bounded telemetry buffer for a single (src_ip, dst_ip, dst_port, proto) flow."""

    flow_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    last_src_port: int = 0
    unique_src_ports: set[int] = field(default_factory=set)
    timestamps: Deque[float] = field(default_factory=lambda: deque(maxlen=FLOW_MAX_EVENTS))
    sizes: Deque[int] = field(default_factory=lambda: deque(maxlen=FLOW_MAX_EVENTS))
    flags: Deque[int] = field(default_factory=lambda: deque(maxlen=FLOW_MAX_EVENTS))
    total_packets: int = 0
    total_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    syn_ack_replies: int = 0
    syn_ack_timestamps: Deque[float] = field(default_factory=lambda: deque(maxlen=FLOW_MAX_EVENTS))

    def record_packet(self, pkt: PacketEvent) -> None:
        if self.first_seen == 0.0:
            self.first_seen = pkt.timestamp
        self.last_seen = max(self.last_seen, pkt.timestamp)
        self.last_src_port = pkt.src_port
        if len(self.unique_src_ports) < 1024:
            self.unique_src_ports.add(pkt.src_port)
        self.timestamps.append(pkt.timestamp)
        self.sizes.append(pkt.length)
        self.flags.append(pkt.tcp_flags)
        self.total_packets += 1
        self.total_bytes += pkt.length

    def record_syn_ack_reply(self, ts: float) -> None:
        self.syn_ack_replies += 1
        self.syn_ack_timestamps.append(ts)


def resample_series(
    timestamps: np.ndarray,
    sizes: np.ndarray,
    fs: float,
    window_sec: float,
    end_time: Optional[float] = None,
    metric: str = "count",
) -> Tuple[np.ndarray, np.ndarray]:
    """Bin irregular packet events onto a uniform time grid ending at end_time."""
    fs = max(float(fs), 1.0)
    window_sec = max(float(window_sec), 4.0)
    n_samples = max(int(round(fs * window_sec)), 16)
    times_rel = np.linspace(-window_sec + (1.0 / fs), 0.0, n_samples)
    signal = np.zeros(n_samples, dtype=np.float64)

    if timestamps.size == 0:
        return times_rel, signal

    if end_time is None:
        end_time = float(timestamps[-1])
    start_time = end_time - window_sec
    mask = (timestamps >= start_time) & (timestamps <= end_time)
    if not np.any(mask):
        return times_rel, signal

    ts_win = timestamps[mask]
    sz_win = sizes[mask]
    idx = np.floor((ts_win - start_time) * fs).astype(np.int64)
    idx = np.clip(idx, 0, n_samples - 1)

    if metric == "bytes":
        np.add.at(signal, idx, sz_win.astype(np.float64))
    else:
        np.add.at(signal, idx, 1.0)

    return times_rel, signal


class FlowTracker:
    """Tracks active 5-tuple flows and global packet aggregate in thread-safe ring buffers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._flows: Dict[str, FlowState] = {}
        self._global_timestamps: Deque[float] = deque(maxlen=GLOBAL_MAX_EVENTS)
        self._global_sizes: Deque[int] = deque(maxlen=GLOBAL_MAX_EVENTS)
        self._global_flags: Deque[int] = deque(maxlen=GLOBAL_MAX_EVENTS)
        self._global_protocols: Deque[str] = deque(maxlen=GLOBAL_MAX_EVENTS)
        self._total_packets: int = 0
        self._total_bytes: int = 0
        self._last_event_ts: float = 0.0

    def reset(self) -> None:
        with self._lock:
            self._flows.clear()
            self._global_timestamps.clear()
            self._global_sizes.clear()
            self._global_flags.clear()
            self._global_protocols.clear()
            self._total_packets = 0
            self._total_bytes = 0
            self._last_event_ts = 0.0

    def ingest(self, pkt: PacketEvent) -> None:
        with self._lock:
            self._global_timestamps.append(pkt.timestamp)
            self._global_sizes.append(pkt.length)
            self._global_flags.append(pkt.tcp_flags)
            self._global_protocols.append(pkt.protocol)
            self._total_packets += 1
            self._total_bytes += pkt.length
            if pkt.timestamp > self._last_event_ts:
                self._last_event_ts = pkt.timestamp

            # Track SYN-ACK replies back onto the originating client flow when present
            is_syn_ack = pkt.protocol == "TCP" and (pkt.tcp_flags & TCP_SYN) and (pkt.tcp_flags & TCP_ACK)
            if is_syn_ack:
                rev_id = make_flow_id(pkt.dst_ip, pkt.src_ip, pkt.src_port, pkt.protocol)
                rev_flow = self._flows.get(rev_id)
                if rev_flow is not None:
                    rev_flow.record_syn_ack_reply(pkt.timestamp)

            fid = make_flow_id(pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.protocol)
            flow = self._flows.get(fid)
            if flow is None:
                if len(self._flows) >= MAX_ACTIVE_FLOWS:
                    self._evict_oldest_locked()
                flow = FlowState(
                    flow_id=fid,
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                )
                self._flows[fid] = flow
            flow.record_packet(pkt)

    def ingest_batch(self, packets: List[PacketEvent]) -> None:
        with self._lock:
            for pkt in packets:
                self.ingest(pkt)

    def _evict_oldest_locked(self) -> None:
        if not self._flows:
            return
        oldest_key = min(self._flows, key=lambda k: self._flows[k].last_seen)
        del self._flows[oldest_key]

    def prune_idle(self, ref_time: Optional[float] = None, timeout_sec: float = FLOW_IDLE_TIMEOUT_SEC) -> int:
        with self._lock:
            if ref_time is None:
                ref_time = self._last_event_ts or time.time()
            stale = [fid for fid, f in self._flows.items() if (ref_time - f.last_seen) > timeout_sec]
            for fid in stale:
                del self._flows[fid]
            return len(stale)

    def _compute_flag_stats(self, ts_arr: np.ndarray, fl_arr: np.ndarray, start_ts: float, end_ts: float, reply_ts: Optional[np.ndarray] = None) -> dict:
        mask = (ts_arr >= start_ts) & (ts_arr <= end_ts)
        f_win = fl_arr[mask]
        syn_only = int(np.sum(((f_win & TCP_SYN) != 0) & ((f_win & TCP_ACK) == 0)))
        syn_ack = int(np.sum(((f_win & TCP_SYN) != 0) & ((f_win & TCP_ACK) != 0)))
        ack = int(np.sum(((f_win & TCP_ACK) != 0) & ((f_win & TCP_SYN) == 0)))
        rst = int(np.sum((f_win & TCP_RST) != 0))
        fin = int(np.sum((f_win & TCP_FIN) != 0))
        psh = int(np.sum((f_win & TCP_PSH) != 0))

        syn_ack_replies = 0
        if reply_ts is not None and reply_ts.size > 0:
            syn_ack_replies = int(np.sum((reply_ts >= start_ts) & (reply_ts <= end_ts)))

        effective_syn_ack = syn_ack + syn_ack_replies
        duration = max(end_ts - start_ts, 1.0)
        syn_rate = syn_only / duration
        syn_ack_ratio = syn_only / max(effective_syn_ack, 1)

        return {
            "syn_only": syn_only,
            "syn_ack": effective_syn_ack,
            "ack": ack,
            "rst": rst,
            "fin": fin,
            "psh": psh,
            "syn_rate": round(syn_rate, 3),
            "syn_ack_ratio": round(syn_ack_ratio, 3),
        }

    def get_global_window(self, window_sec: float, end_time: Optional[float] = None) -> dict:
        with self._lock:
            ts_arr = np.asarray(self._global_timestamps, dtype=np.float64)
            sz_arr = np.asarray(self._global_sizes, dtype=np.float64)
            fl_arr = np.asarray(self._global_flags, dtype=np.int32)
            pr_arr = np.asarray(self._global_protocols, dtype=object)
            ref_end = end_time if end_time is not None else (self._last_event_ts or time.time())
            start_ts = ref_end - window_sec
            mask = (ts_arr >= start_ts) & (ts_arr <= ref_end)
            ts_win = ts_arr[mask]
            sz_win = sz_arr[mask]
            pr_win = pr_arr[mask]
            tcp_n = int(np.sum(pr_win == "TCP"))
            udp_n = int(np.sum(pr_win == "UDP"))
            icmp_n = int(np.sum(pr_win == "ICMP"))
            other_n = int(pr_win.size) - tcp_n - udp_n - icmp_n
            flags = self._compute_flag_stats(ts_arr, fl_arr, start_ts, ref_end)
            duration = max(window_sec, 1.0)
            return {
                "end_time": ref_end,
                "start_time": start_ts,
                "timestamps": ts_win,
                "sizes": sz_win,
                "packet_count": int(ts_win.size),
                "total_packets": self._total_packets,
                "total_bytes": self._total_bytes,
                "packet_rate": round(float(ts_win.size) / duration, 2),
                "byte_rate": round(float(np.sum(sz_win)) / duration, 1) if sz_win.size else 0.0,
                "flags": flags,
                "protocol_mix": {"TCP": tcp_n, "UDP": udp_n, "ICMP": icmp_n, "OTHER": other_n},
                "active_flows": len(self._flows),
            }

    def get_flow_snapshot(self, flow_id: str, window_sec: float, end_time: Optional[float] = None) -> Optional[dict]:
        with self._lock:
            flow = self._flows.get(flow_id)
            if flow is None:
                return None
            ref_end = end_time if end_time is not None else (self._last_event_ts or time.time())
            return self._build_flow_snapshot_locked(flow, window_sec, ref_end)

    def get_all_flow_snapshots(self, window_sec: float, end_time: Optional[float] = None) -> List[dict]:
        with self._lock:
            ref_end = end_time if end_time is not None else (self._last_event_ts or time.time())
            snaps = [self._build_flow_snapshot_locked(flow, window_sec, ref_end) for flow in self._flows.values()]
            return [s for s in snaps if s["packet_count"] > 0]

    def _build_flow_snapshot_locked(self, flow: FlowState, window_sec: float, end_time: float) -> dict:
        ts_arr = np.asarray(flow.timestamps, dtype=np.float64)
        sz_arr = np.asarray(flow.sizes, dtype=np.float64)
        fl_arr = np.asarray(flow.flags, dtype=np.int32)
        rep_arr = np.asarray(flow.syn_ack_timestamps, dtype=np.float64)

        start_ts = end_time - window_sec
        mask = (ts_arr >= start_ts) & (ts_arr <= end_time)
        ts_win = ts_arr[mask]
        sz_win = sz_arr[mask]

        if ts_win.size >= 2:
            ts_sorted = np.sort(ts_win)
            iats = np.diff(ts_sorted)
            iats_pos = iats[iats > 1e-6]
            if iats_pos.size >= 1:
                iat_mean = float(np.mean(iats_pos))
                iat_std = float(np.std(iats_pos))
                iat_cv = iat_std / max(iat_mean, 1e-6)
            else:
                iat_mean, iat_std, iat_cv = 0.0, 0.0, 1.0
            span = max(float(ts_sorted[-1] - ts_sorted[0]), 1.0)
        else:
            iat_mean, iat_std, iat_cv = 0.0, 0.0, 1.0
            span = max(window_sec, 1.0)

        flags = self._compute_flag_stats(ts_arr, fl_arr, start_ts, end_time, rep_arr)
        effective_span = min(window_sec, max(span, 1.0)) if ts_win.size >= 2 else window_sec
        # Use window_sec for SYN flood rate so brief bursts normalize consistently,
        # and active span for per-flow rate when flow spans >= 3s.
        packet_rate = float(ts_win.size) / max(effective_span, 1.0)
        byte_rate = float(np.sum(sz_win)) / max(effective_span, 1.0) if sz_win.size else 0.0
        syn_rate_active = flags["syn_only"] / max(effective_span, 1.0)
        flags["syn_rate_active"] = round(syn_rate_active, 3)

        return {
            "flow_id": flow.flow_id,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.last_src_port,
            "unique_src_ports": len(flow.unique_src_ports),
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "timestamps": ts_win,
            "sizes": sz_win,
            "packet_count": int(ts_win.size),
            "total_packets": flow.total_packets,
            "total_bytes": flow.total_bytes,
            "avg_size": round(float(np.mean(sz_win)), 1) if sz_win.size else 0.0,
            "packet_rate": round(packet_rate, 3),
            "byte_rate": round(byte_rate, 1),
            "iat_mean": round(iat_mean, 4),
            "iat_std": round(iat_std, 4),
            "iat_cv": round(iat_cv, 4),
            "first_seen": round(flow.first_seen, 3),
            "last_seen": round(flow.last_seen, 3),
            "flags": flags,
        }
