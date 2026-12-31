"""Spectral NetGuard — Flask + SocketIO real-time CCN & DSP anomaly detection server."""

from __future__ import annotations

import csv
import datetime
import io
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from flask import Flask, Response, jsonify, render_template, request
from flask_socketio import SocketIO, emit

from config import (
    AUTO_START_SIM,
    DEFAULT_SCENARIO,
    HOST,
    PORT,
    TELEMETRY_INTERVAL_SEC,
    AppConfig,
)
from core.capture import (
    LiveCaptureManager,
    PacketEvent,
    PcapReplayController,
    build_sample_pcap_bytes,
)
from core.containment import ContainmentEngine, ContainmentError
from core.dsp_engine import DSPConfig, analyze_signal
from core.flow_tracker import FlowTracker, resample_series
from core.scorer import cluster_flows, score_flow
from simulator.engine import VALID_SCENARIOS, SimulatorEngine


class NetGuardRuntime:
    """Thread-safe coordinator uniting capture, flow tracking, DSP, scoring, and containment."""

    def __init__(self, app_config: Optional[AppConfig] = None) -> None:
        self.cfg = app_config or AppConfig()
        self._lock = threading.RLock()
        self.mode: str = "sim"  # "sim" | "pcap" | "live"
        self.dsp_config: DSPConfig = DSPConfig(
            fs=self.cfg.fs,
            window_sec=self.cfg.window_sec,
            nperseg=self.cfg.nperseg,
            noverlap=self.cfg.noverlap,
            stft_nperseg=self.cfg.stft_nperseg,
            stft_noverlap=self.cfg.stft_noverlap,
        )
        self.started_at: float = time.time()
        self.selected_flow_id: Optional[str] = None
        self.flow_tracker = FlowTracker()
        self.containment = ContainmentEngine(self.cfg.protected_cidrs)
        self.pcap = PcapReplayController()
        self.live = LiveCaptureManager()
        self.sim = SimulatorEngine(
            emit_callback=self._on_packets,
        )
        self._alerts: Deque[dict] = deque(maxlen=60)
        self._alert_seen: Dict[str, float] = {}
        self._last_frame_ts: float = 0.0
        self._pcap_last_replay_end: float = 0.0
        self._pcap_record_alerts_once: bool = False

    def _on_packets(self, packets: List[PacketEvent]) -> None:
        if not packets:
            return
        filtered = self.containment.filter_packets(packets)
        if filtered:
            self.flow_tracker.ingest_batch(filtered)

    def _on_live_packet(self, pkt: PacketEvent) -> None:
        if not self.containment.admit(pkt):
            return
        self.flow_tracker.ingest(pkt)

    def on_containment_changed(self) -> None:
        if self.mode == "pcap" and self.pcap.packets:
            self._rebuild_pcap_window(self.pcap.get_current_ts())

    def _record_alert(self, flow: dict) -> None:
        key = f"{flow['flow_id']}:{flow['classification']}"
        now = time.time()
        last = self._alert_seen.get(key, 0.0)
        if now - last < 8.0:
            return
        self._alert_seen[key] = now

        if flow["classification"] == "DDOS_SYN_FLOOD":
            msg = (
                f"SYN flood from {flow['src_ip']} → {flow['dst_ip']}:{flow['dst_port']} "
                f"({flow['flags']['syn_rate_active']:.1f} SYN/s, ratio {flow['flags']['syn_ack_ratio']:.1f}×)"
            )
        elif flow["classification"] == "C2_BEACON":
            msg = (
                f"Periodic C2 beacon {flow['src_ip']} → {flow['dst_ip']}:{flow['dst_port']} "
                f"(P={flow['p_score']:.0f}, f={flow['dominant_freq']:.2f} Hz / T={flow['dominant_period_sec']:.1f}s)"
            )
        else:
            msg = (
                f"Suspect periodicity on {flow['src_ip']} → {flow['dst_ip']}:{flow['dst_port']} "
                f"(P={flow['p_score']:.0f}, f={flow['dominant_freq']:.2f} Hz)"
            )

        with self._lock:
            self._alerts.appendleft(
                {
                    "id": f"{int(now * 1000)}-{flow['flow_id']}",
                    "timestamp": round(now, 2),
                    "severity": flow["severity"],
                    "classification": flow["classification"],
                    "flow_id": flow["flow_id"],
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "dst_port": flow["dst_port"],
                    "p_score": flow["p_score"],
                    "dominant_freq": flow["dominant_freq"],
                    "message": msg,
                }
            )
        if flow["severity"] == "critical":
            self.containment.log_alert(
                flow["src_ip"],
                msg,
                key=f"{flow['src_ip']}:{flow['classification']}",
            )

    def _rebuild_pcap_window(self, target_ts: float, reset_alerts: bool = False) -> None:
        self.flow_tracker.reset()
        if reset_alerts:
            with self._lock:
                self._alerts.clear()
                self._alert_seen.clear()
                self._pcap_record_alerts_once = True
        window_pkts = self.pcap.packets_up_to(target_ts, window_sec=max(self.dsp_config.window_sec * 1.5, 90.0))
        filtered = self.containment.filter_window(window_pkts)
        self.flow_tracker.ingest_batch(filtered)
        self._pcap_last_replay_end = target_ts

    def switch_mode(self, mode: str, interface: Optional[str] = None) -> dict:
        if mode not in ("sim", "pcap", "live"):
            raise ValueError("Mode must be 'sim', 'pcap', or 'live'.")

        with self._lock:
            self.sim.stop()
            self.live.stop()
            self.pcap.set_playing(False)
            self.selected_flow_id = None
            self.flow_tracker.reset()
            self._alerts.clear()
            self._alert_seen.clear()
            self.mode = mode
            self.containment.set_ingest_mode(mode)

        if mode == "sim":
            self.sim.start(self.sim.scenario or DEFAULT_SCENARIO, prewarm_sec=36.0)
        elif mode == "pcap":
            if not self.pcap.packets:
                self.load_demo_pcap()
            else:
                self._rebuild_pcap_window(self.pcap.get_current_ts())
        elif mode == "live":
            self.live.start(self._on_live_packet, interface=interface)

        return self.get_status()

    def load_demo_pcap(self) -> dict:
        raw = build_sample_pcap_bytes(duration_sec=60.0)
        state = self.pcap.load_bytes(raw, "sample_mixed_capture.pcap")
        with self._lock:
            self.sim.stop()
            self.live.stop()
            self.mode = "pcap"
            self.containment.set_ingest_mode("pcap")
            self.selected_flow_id = None
            self._alerts.clear()
            self._alert_seen.clear()
        self._rebuild_pcap_window(self.pcap.get_current_ts(), reset_alerts=True)
        return state

    def load_uploaded_pcap(self, data: bytes, filename: str) -> dict:
        state = self.pcap.load_bytes(data, filename or "upload.pcap")
        with self._lock:
            self.sim.stop()
            self.live.stop()
            self.mode = "pcap"
            self.containment.set_ingest_mode("pcap")
            self.selected_flow_id = None
            self._alerts.clear()
            self._alert_seen.clear()
        self._rebuild_pcap_window(self.pcap.get_current_ts(), reset_alerts=True)
        return state

    def pcap_control(self, action: str, value: Any = None) -> dict:
        if not self.pcap.packets:
            raise ValueError("No PCAP file loaded.")
        if action == "play":
            return self.pcap.set_playing(True)
        if action == "pause":
            return self.pcap.set_playing(False)
        if action == "seek":
            target_ts = self.pcap.seek(float(value))
            self._rebuild_pcap_window(target_ts, reset_alerts=True)
            return self.pcap.get_state()
        if action == "speed":
            return self.pcap.set_speed(float(value))
        raise ValueError(f"Unsupported PCAP action: {action!r}")

    def update_dsp_config(self, payload: dict) -> dict:
        with self._lock:
            cur = self.dsp_config.to_dict()
            for key in (
                "fs",
                "window_sec",
                "window_fn",
                "detrend",
                "spectrum_method",
                "filter_type",
                "low_cut",
                "high_cut",
                "filter_order",
                "nperseg",
                "noverlap",
                "stft_nperseg",
                "stft_noverlap",
                "signal_metric",
            ):
                if key in payload and payload[key] is not None:
                    cur[key] = payload[key]
            self.dsp_config = DSPConfig(**cur).normalized()
            if self.mode == "pcap" and self.pcap.packets:
                self._rebuild_pcap_window(self.pcap.get_current_ts())
            return self.dsp_config.to_dict()

    def set_selected_flow(self, flow_id: Optional[str]) -> Optional[str]:
        with self._lock:
            self.selected_flow_id = flow_id or None
            return self.selected_flow_id

    def _evaluate_flows(self, window_sec: float, end_time: float) -> Tuple[List[dict], List[dict]]:
        cfg = self.dsp_config
        snaps = self.flow_tracker.get_all_flow_snapshots(window_sec=window_sec, end_time=end_time)
        scored: List[dict] = []

        allow_alerts = not (self.mode == "pcap" and not self.pcap.playing and not self._pcap_record_alerts_once)
        self._pcap_record_alerts_once = False

        # Score the busiest/most-relevant flows for smooth real-time cadence
        snaps.sort(key=lambda s: s["packet_count"], reverse=True)
        for snap in snaps[:40]:
            ts_arr = snap["timestamps"]
            sz_arr = snap["sizes"]
            if ts_arr.size >= 4:
                _t_rel, sig = resample_series(
                    ts_arr, sz_arr, fs=cfg.fs, window_sec=window_sec, end_time=end_time, metric=cfg.signal_metric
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
                    "lomb_scargle": {"peak_power": 0.0, "dominant_freq": 0.0, "pmr": 1.0},
                    "autocorr": {"peak_lag": 0.0, "peak_val": 0.0},
                    "cepstrum": {"quefrency_sec": [], "values": [], "peak_period_sec": 0.0, "peak_freq_hz": 0.0, "peak_val": 0.0, "peak_z": 0.0},
                    "harmonics": [],
                }

            sc = score_flow(
                snap,
                dsp_res,
                p_warning=self.cfg.p_score_warning,
                p_critical=self.cfg.p_score_critical,
                min_packets=self.cfg.min_packets_for_scoring,
                syn_rate_threshold=self.cfg.syn_flood_rate_threshold,
                syn_ack_ratio_threshold=self.cfg.syn_ack_ratio_threshold,
            )

            active_rule = self.containment.rule_for(snap["src_ip"])
            cls_name = sc.get("classification", "")
            if cls_name == "DDOS_SYN_FLOOD":
                recommended_action = "SHAPE"
            elif cls_name in ("C2_BEACON", "BEACON_SUSPECT"):
                recommended_action = "DROP"
            else:
                recommended_action = None

            entry = {
                "flow_id": snap["flow_id"],
                "src_ip": snap["src_ip"],
                "dst_ip": snap["dst_ip"],
                "src_port": snap["src_port"],
                "unique_src_ports": snap["unique_src_ports"],
                "dst_port": snap["dst_port"],
                "protocol": snap["protocol"],
                "packet_count": snap["packet_count"],
                "total_packets": snap["total_packets"],
                "total_bytes": snap["total_bytes"],
                "avg_size": snap["avg_size"],
                "packet_rate": snap["packet_rate"],
                "byte_rate": snap["byte_rate"],
                "iat_mean": snap["iat_mean"],
                "iat_std": snap["iat_std"],
                "iat_cv": snap["iat_cv"],
                "flags": snap["flags"],
                "first_seen": snap["first_seen"],
                "last_seen": snap["last_seen"],
                "spectral_entropy": dsp_res["spectral_entropy"],
                "dominant_freq": dsp_res["dominant_freq"],
                "dominant_period_sec": dsp_res["dominant_period_sec"],
                "pmr_db": dsp_res["pmr_db"],
                "acf_peak_lag": dsp_res["autocorr"]["peak_lag"],
                "acf_peak_val": dsp_res["autocorr"]["peak_val"],
                "blocked": active_rule is not None,
                "containment_action": active_rule["action"] if active_rule else None,
                "recommended_action": recommended_action,
                "cluster_id": -1,
                **sc,
            }
            scored.append(entry)

            if allow_alerts and entry["severity"] in ("critical", "warning"):
                self._record_alert(entry)
                if entry["severity"] == "critical" and not entry["blocked"]:
                    applied = self.containment.auto_contain_flow(entry)
                    if applied is not None:
                        entry["blocked"] = True
                        entry["containment_action"] = applied["action"]

        clusters = cluster_flows(scored, eps=self.cfg.dbscan_eps, min_samples=self.cfg.dbscan_min_samples)
        scored.sort(
            key=lambda f: (
                {"critical": 2, "warning": 1, "normal": 0}.get(f["severity"], 0),
                max(f["p_score"], f["ddos_score"]),
                f["packet_count"],
            ),
            reverse=True,
        )
        return scored, clusters

    def analyze_target(self, flow_id: Optional[str] = None, end_time: Optional[float] = None) -> dict:
        cfg = self.dsp_config
        target = flow_id if flow_id is not None else self.selected_flow_id
        ref_end = end_time if end_time is not None else (
            self.pcap.get_current_ts() if self.mode == "pcap" and self.pcap.packets else time.time()
        )
        if target:
            snap = self.flow_tracker.get_flow_snapshot(target, window_sec=cfg.window_sec, end_time=ref_end)
            if snap is not None and snap["packet_count"] >= 2:
                _t_rel, raw_sig = resample_series(
                    snap["timestamps"], snap["sizes"], fs=cfg.fs, window_sec=cfg.window_sec, end_time=ref_end, metric=cfg.signal_metric
                )
                dsp = analyze_signal(
                    raw_sig,
                    fs=cfg.fs,
                    event_times=snap["timestamps"],
                    event_values=snap["sizes"],
                    config=cfg,
                    include_stft=True,
                )
                sc = score_flow(
                    snap,
                    dsp,
                    p_warning=self.cfg.p_score_warning,
                    p_critical=self.cfg.p_score_critical,
                    min_packets=self.cfg.min_packets_for_scoring,
                    syn_rate_threshold=self.cfg.syn_flood_rate_threshold,
                    syn_ack_ratio_threshold=self.cfg.syn_ack_ratio_threshold,
                )
                return {
                    "scope": "flow",
                    "flow_id": target,
                    "label": f"{snap['src_ip']} → {snap['dst_ip']}:{snap['dst_port']}/{snap['protocol']}",
                    "score": sc,
                    "dsp": dsp,
                }

        glob = self.flow_tracker.get_global_window(window_sec=cfg.window_sec, end_time=ref_end)
        _t_rel, raw_sig = resample_series(
            glob["timestamps"], glob["sizes"], fs=cfg.fs, window_sec=cfg.window_sec, end_time=glob["end_time"], metric=cfg.signal_metric
        )
        dsp = analyze_signal(
            raw_sig,
            fs=cfg.fs,
            event_times=glob["timestamps"],
            event_values=glob["sizes"],
            config=cfg,
            include_stft=True,
        )
        return {
            "scope": "global",
            "flow_id": None,
            "label": "Aggregate Network Stream",
            "score": None,
            "dsp": dsp,
        }

    def build_telemetry_frame(self, flow_id: Optional[str] = None) -> dict:
        self.containment.expire_rules()
        if self.mode == "pcap" and self.pcap.playing:
            delta = self.pcap.advance()
            if delta is not None:
                self._rebuild_pcap_window(delta[1])

        ref_end = self.pcap.get_current_ts() if (self.mode == "pcap" and self.pcap.packets) else time.time()
        glob = self.flow_tracker.get_global_window(window_sec=self.dsp_config.window_sec, end_time=ref_end)
        flows, clusters = self._evaluate_flows(window_sec=self.dsp_config.window_sec, end_time=glob["end_time"])
        analysis = self.analyze_target(flow_id=flow_id, end_time=glob["end_time"])

        # Top threat score for KPI strip
        max_p = max((f["p_score"] for f in flows), default=0.0)
        beacon_count = sum(1 for f in flows if f["classification"] in ("C2_BEACON", "BEACON_SUSPECT"))
        flood_count = sum(1 for f in flows if f["classification"] == "DDOS_SYN_FLOOD")
        critical_count = sum(1 for f in flows if f["severity"] == "critical")
        flagged_count = sum(1 for f in flows if f["severity"] in ("critical", "warning"))

        _sp_t, sp_sig = resample_series(
            glob["timestamps"], glob["sizes"], fs=10.0, window_sec=30.0, end_time=glob["end_time"], metric="count"
        )
        sparkline = [round(float(v), 2) for v in sp_sig.tolist()]

        now = time.time()
        self._last_frame_ts = now
        return {
            "timestamp": round(now, 2),
            "uptime_sec": round(max(0.0, now - self.started_at), 1),
            "mode": self.mode,
            "sim": self.sim.get_state(),
            "pcap": self.pcap.get_state(),
            "live": self.live.get_state(),
            "dsp_config": self.dsp_config.to_dict(),
            "containment": self.containment.get_state(now=now),
            "kpis": {
                "packet_rate": glob["packet_rate"],
                "byte_rate": glob["byte_rate"],
                "total_packets": glob["total_packets"],
                "active_flows": len(flows),
                "max_p_score": round(max_p, 1),
                "spectral_entropy": analysis["dsp"]["spectral_entropy"],
                "dominant_freq": analysis["dsp"]["dominant_freq"],
                "dominant_period_sec": analysis["dsp"]["dominant_period_sec"],
                "syn_ack_ratio": glob["flags"]["syn_ack_ratio"],
                "syn_only": glob["flags"]["syn_only"],
                "beacon_count": beacon_count,
                "flood_count": flood_count,
                "critical_count": critical_count,
            },
            "overview": {
                "sparkline": sparkline,
                "sparkline_fs": 10,
                "protocol_mix": glob["protocol_mix"],
                "syn_only": glob["flags"]["syn_only"],
                "syn_ack": glob["flags"]["syn_ack"],
                "syn_ack_ratio": glob["flags"]["syn_ack_ratio"],
                "flow_health": {
                    "total": len(flows),
                    "flagged": flagged_count,
                    "normal": max(0, len(flows) - flagged_count),
                },
            },
            "analysis": analysis,
            "flows": flows,
            "clusters": clusters,
            "alerts": list(self._alerts)[:30],
        }

    def get_status(self) -> dict:
        now = time.time()
        return {
            "mode": self.mode,
            "uptime_sec": round(max(0.0, now - self.started_at), 1),
            "sim": self.sim.get_state(),
            "pcap": self.pcap.get_state(),
            "live": self.live.get_state(),
            "dsp_config": self.dsp_config.to_dict(),
            "containment": self.containment.get_state(now=now),
            "selected_flow_id": self.selected_flow_id,
            "last_frame_ts": round(self._last_frame_ts, 2),
        }

    def shutdown(self) -> None:
        self.sim.stop()
        self.live.stop()


def create_app(testing: bool = False) -> Tuple[Flask, SocketIO, NetGuardRuntime]:
    """Application factory returning (flask_app, socketio, runtime)."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB PCAP upload cap
    app.config["TESTING"] = testing

    socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*", logger=False, engineio_logger=False)
    runtime = NetGuardRuntime()

    bg_stop = threading.Event()
    bg_started = False
    bg_lock = threading.Lock()

    def _telemetry_loop() -> None:
        while not bg_stop.wait(runtime.cfg.telemetry_interval_sec):
            try:
                frame = runtime.build_telemetry_frame()
                socketio.emit("telemetry_frame", frame)
            except Exception as exc:  # keep broadcaster alive and surface error cleanly
                socketio.emit("telemetry_error", {"error": str(exc)})

    def _ensure_bg_thread() -> None:
        nonlocal bg_started
        if testing:
            return
        with bg_lock:
            if not bg_started:
                bg_started = True
                threading.Thread(target=_telemetry_loop, name="spectral-telemetry", daemon=True).start()

    @socketio.on("connect")
    def _handle_connect() -> None:
        _ensure_bg_thread()
        emit("telemetry_frame", runtime.build_telemetry_frame())

    @socketio.on("select_flow")
    def _handle_select_flow(data: Any) -> None:
        fid = data.get("flow_id") if isinstance(data, dict) else None
        runtime.set_selected_flow(fid)
        emit("telemetry_frame", runtime.build_telemetry_frame(flow_id=fid))

    # ------------------------------------------------------------------
    # Views & REST API
    # ------------------------------------------------------------------

    @app.route("/")
    def index():
        _ensure_bg_thread()
        return render_template("index.html")

    @app.route("/api/status", methods=["GET"])
    def api_status():
        return jsonify(runtime.get_status())

    @app.route("/api/telemetry", methods=["GET"])
    def api_telemetry():
        flow_id = request.args.get("flow_id") or None
        if flow_id is not None:
            runtime.set_selected_flow(flow_id if flow_id != "__global__" else None)
        return jsonify(runtime.build_telemetry_frame())

    @app.route("/api/mode", methods=["POST"])
    def api_mode():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode", "")).strip().lower()
        iface = data.get("interface")
        try:
            status = runtime.switch_mode(mode, interface=iface)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(status)

    @app.route("/api/sim/start", methods=["POST"])
    def api_sim_start():
        data = request.get_json(silent=True) or {}
        scenario = str(data.get("scenario", runtime.sim.scenario or DEFAULT_SCENARIO)).strip().lower()
        if scenario not in VALID_SCENARIOS:
            return jsonify({"error": f"Unknown scenario {scenario!r}."}), 400
        jitter = data.get("jitter_ratio")
        prewarm = float(data.get("prewarm_sec", 36.0))
        with runtime._lock:
            runtime.live.stop()
            runtime.pcap.set_playing(False)
            runtime.mode = "sim"
            runtime.containment.set_ingest_mode("sim")
            runtime.selected_flow_id = None
            runtime.flow_tracker.reset()
            runtime._alerts.clear()
            runtime._alert_seen.clear()
        state = runtime.sim.start(scenario=scenario, prewarm_sec=prewarm, jitter_ratio=jitter)
        return jsonify({"sim": state, "frame": runtime.build_telemetry_frame()})

    @app.route("/api/sim/stop", methods=["POST"])
    def api_sim_stop():
        state = runtime.sim.stop()
        return jsonify({"sim": state})

    @app.route("/api/sim/shift", methods=["POST"])
    def api_sim_shift():
        data = request.get_json(silent=True) or {}
        target = data.get("interval_sec")
        result = runtime.sim.trigger_c2_shift(float(target) if target is not None else None)
        return jsonify({"shift": result, "sim": runtime.sim.get_state()})

    @app.route("/api/dsp/config", methods=["POST"])
    def api_dsp_config():
        data = request.get_json(silent=True) or {}
        try:
            cfg = runtime.update_dsp_config(data)
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"dsp_config": cfg, "analysis": runtime.analyze_target()})

    @app.route("/api/pcap/demo", methods=["POST"])
    def api_pcap_demo():
        try:
            state = runtime.load_demo_pcap()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"pcap": state, "frame": runtime.build_telemetry_frame()})

    @app.route("/api/pcap/upload", methods=["POST"])
    def api_pcap_upload():
        if "file" not in request.files:
            return jsonify({"error": "Missing multipart 'file' field."}), 400
        file_obj = request.files["file"]
        filename = (file_obj.filename or "capture.pcap").strip()
        lower = filename.lower()
        if not (lower.endswith(".pcap") or lower.endswith(".pcapng") or lower.endswith(".cap")):
            return jsonify({"error": "Unsupported file type. Upload a .pcap or .pcapng capture."}), 400
        data = file_obj.read()
        if not data:
            return jsonify({"error": "Uploaded file is empty."}), 400
        try:
            state = runtime.load_uploaded_pcap(data, filename)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"pcap": state, "frame": runtime.build_telemetry_frame()})

    @app.route("/api/pcap/control", methods=["POST"])
    def api_pcap_control():
        data = request.get_json(silent=True) or {}
        action = str(data.get("action", "")).strip().lower()
        value = data.get("value")
        try:
            state = runtime.pcap_control(action, value=value)
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"pcap": state, "frame": runtime.build_telemetry_frame()})

    @app.route("/api/flows", methods=["GET"])
    def api_flows():
        ref_end = runtime.pcap.get_current_ts() if (runtime.mode == "pcap" and runtime.pcap.packets) else time.time()
        flows, clusters = runtime._evaluate_flows(window_sec=runtime.dsp_config.window_sec, end_time=ref_end)
        return jsonify({"flows": flows, "clusters": clusters, "count": len(flows)})

    @app.route("/api/flows/<path:flow_id>/analysis", methods=["GET"])
    def api_flow_analysis(flow_id: str):
        select = request.args.get("select", "0") == "1"
        if select:
            runtime.set_selected_flow(flow_id)
        analysis = runtime.analyze_target(flow_id=flow_id)
        return jsonify(analysis)

    @app.route("/api/containment", methods=["GET"])
    def api_containment():
        runtime.containment.expire_rules()
        return jsonify(runtime.containment.get_state())

    def _parse_optional_float(val: Any) -> Optional[float]:
        if val is None or val == "":
            return None
        return float(val)

    @app.route("/api/containment/block", methods=["POST"])
    @app.route("/api/containment/drop", methods=["POST"])
    def api_containment_drop():
        data = request.get_json(silent=True) or {}
        ip = str(data.get("ip", "")).strip()
        reason = str(data.get("reason", "Manual operator drop")).strip()
        try:
            ttl = _parse_optional_float(data.get("ttl_sec"))
            record = runtime.containment.drop_ip(ip, reason=reason, triggered_by="operator", ttl_sec=ttl)
        except ValueError as exc:
            return jsonify({"error": f"Invalid numeric parameter: {exc}", "containment": runtime.containment.get_state()}), 400
        except ContainmentError as exc:
            return jsonify({"error": str(exc), "containment": runtime.containment.get_state()}), exc.status_code
        runtime.on_containment_changed()
        return jsonify({"result": record, "containment": runtime.containment.get_state()})

    @app.route("/api/containment/shape", methods=["POST"])
    def api_containment_shape():
        data = request.get_json(silent=True) or {}
        ip = str(data.get("ip", "")).strip()
        reason = str(data.get("reason", "Manual SYN rate-limit")).strip()
        try:
            ttl = _parse_optional_float(data.get("ttl_sec"))
            rate = _parse_optional_float(data.get("rate_pps"))
            burst_raw = data.get("burst")
            burst = int(burst_raw) if burst_raw not in (None, "") else None
            record = runtime.containment.shape_ip(
                ip,
                rate_pps=rate,
                burst=burst,
                reason=reason,
                triggered_by="operator",
                ttl_sec=ttl,
            )
        except ValueError as exc:
            return jsonify({"error": f"Invalid numeric parameter: {exc}", "containment": runtime.containment.get_state()}), 400
        except ContainmentError as exc:
            return jsonify({"error": str(exc), "containment": runtime.containment.get_state()}), exc.status_code
        runtime.on_containment_changed()
        return jsonify({"result": record, "containment": runtime.containment.get_state()})

    @app.route("/api/containment/unblock", methods=["POST"])
    @app.route("/api/containment/rollback", methods=["POST"])
    def api_containment_unblock():
        data = request.get_json(silent=True) or {}
        ip = str(data.get("ip", "")).strip()
        reason = str(data.get("reason", "Operator rollback")).strip() or "Operator rollback"
        try:
            record = runtime.containment.unblock_ip(ip, triggered_by="operator", reason=reason)
        except ContainmentError as exc:
            return jsonify({"error": str(exc), "containment": runtime.containment.get_state()}), exc.status_code
        runtime.on_containment_changed()
        return jsonify({"result": record, "containment": runtime.containment.get_state()})

    @app.route("/api/containment/release_all", methods=["POST"])
    def api_containment_release_all():
        try:
            result = runtime.containment.release_all(triggered_by="operator")
        except ContainmentError as exc:
            return jsonify({"error": str(exc), "containment": runtime.containment.get_state()}), exc.status_code
        runtime.on_containment_changed()
        return jsonify({"result": result, "containment": runtime.containment.get_state()})

    @app.route("/api/containment/mode", methods=["POST"])
    def api_containment_mode():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode", "")).strip().lower()
        try:
            active = runtime.containment.set_mode(mode, triggered_by="operator")
        except ValueError as exc:
            return jsonify({"error": str(exc), "containment": runtime.containment.get_state()}), 400
        return jsonify({"result": {"mode": active}, "containment": runtime.containment.get_state()})

    @app.route("/api/containment/settings", methods=["POST"])
    def api_containment_settings():
        data = request.get_json(silent=True) or {}
        try:
            if "mode" in data and data["mode"] is not None:
                runtime.containment.set_mode(str(data["mode"]), triggered_by="operator")
            elif "auto_contain" in data:
                runtime.containment.set_auto_contain(bool(data["auto_contain"]))
            runtime.containment.update_settings(
                auto_ttl_sec=_parse_optional_float(data.get("auto_ttl_sec")),
                shape_rate_pps=_parse_optional_float(data.get("shape_rate_pps")),
                shape_burst=int(data["shape_burst"]) if data.get("shape_burst") not in (None, "") else None,
            )
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc), "containment": runtime.containment.get_state()}), 400
        return jsonify({"containment": runtime.containment.get_state()})

    @app.route("/api/containment/test", methods=["POST"])
    def api_containment_test():
        result = runtime.containment.run_self_test()
        return jsonify({"result": result, "containment": runtime.containment.get_state()})

    @app.route("/api/containment/audit", methods=["GET"])
    def api_containment_audit():
        fmt = str(request.args.get("format", "json")).strip().lower()
        action = request.args.get("action") or None
        download = request.args.get("download", "0") == "1"
        entries = runtime.containment.get_audit(action=action)
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            cols = [
                "timestamp_iso",
                "action",
                "rule_action",
                "target_ip",
                "reason",
                "backend",
                "packets_intercepted",
                "ttl_remaining",
                "triggered_by",
                "outcome",
            ]
            writer.writerow(cols)
            for e in entries:
                ts_iso = datetime.datetime.fromtimestamp(
                    float(e["timestamp"]), tz=datetime.timezone.utc
                ).isoformat()
                writer.writerow([
                    ts_iso,
                    e.get("action", ""),
                    e.get("rule_action") or "",
                    e.get("target_ip", ""),
                    e.get("reason", ""),
                    e.get("backend", ""),
                    e.get("packets_intercepted", 0),
                    "" if e.get("ttl_remaining") is None else e.get("ttl_remaining"),
                    e.get("triggered_by", ""),
                    e.get("outcome", ""),
                ])
            return Response(
                buf.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=spectral-netguard-audit.csv"},
            )
        resp = jsonify({"entries": entries, "count": len(entries)})
        if download:
            resp.headers["Content-Disposition"] = "attachment; filename=spectral-netguard-audit.json"
        return resp

    app.extensions["netguard_runtime"] = runtime
    app.extensions["netguard_stop_event"] = bg_stop
    return app, socketio, runtime


app, socketio, runtime = create_app(testing=False)

if __name__ == "__main__":
    if AUTO_START_SIM:
        runtime.sim.start(DEFAULT_SCENARIO, prewarm_sec=36.0)
    print(f"Spectral NetGuard listening on http://{HOST}:{PORT} (mode={runtime.mode}, scenario={runtime.sim.scenario})")
    try:
        socketio.run(app, host=HOST, port=PORT, debug=False, allow_unsafe_werkzeug=True, use_reloader=False)
    finally:
        runtime.shutdown()
