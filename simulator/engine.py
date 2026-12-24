"""Threaded orchestrator for Spectral NetGuard built-in threat scenarios."""

from __future__ import annotations

import threading
import time
from typing import Callable, List, Optional

from core.capture import PacketEvent
from simulator.c2_beacon_sim import C2BeaconGenerator
from simulator.normal_traffic import NormalTrafficGenerator
from simulator.syn_flood_sim import SynFloodGenerator

VALID_SCENARIOS = ("baseline", "c2_beacon", "syn_flood", "combined")


class SimulatorEngine:
    """Runs realistic traffic scenarios in a background thread (zero root required)."""

    def __init__(
        self,
        emit_callback: Callable[[List[PacketEvent]], None],
        is_blocked: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self._emit_callback = emit_callback
        self._is_blocked = is_blocked or (lambda _ip: False)
        self._lock = threading.RLock()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.running: bool = False
        self.scenario: str = "combined"
        self.started_at: float = 0.0
        self.normal_gen = NormalTrafficGenerator(rate_hz=2.6)
        self.c2_gen = C2BeaconGenerator(initial_interval_sec=2.0, shifted_interval_sec=5.0, jitter_ratio=0.25, shift_after_sec=45.0)
        self.syn_gen = SynFloodGenerator(rate_hz=26.0)
        self._emitted_count: int = 0

    def _active_generators(self, scenario: str):
        gens = [self.normal_gen]
        if scenario in ("c2_beacon", "combined"):
            gens.append(self.c2_gen)
        if scenario in ("syn_flood", "combined"):
            gens.append(self.syn_gen)
        return gens

    def start(self, scenario: str = "combined", prewarm_sec: float = 36.0, jitter_ratio: float | None = None) -> dict:
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}. Choose one of {VALID_SCENARIOS}.")
        self.stop()

        with self._lock:
            self.scenario = scenario
            now = time.time()
            self.started_at = now
            self._emitted_count = 0
            self.normal_gen = NormalTrafficGenerator(rate_hz=2.6)
            jr = 0.25 if jitter_ratio is None else max(0.0, min(0.40, float(jitter_ratio)))
            self.c2_gen = C2BeaconGenerator(
                initial_interval_sec=2.0,
                shifted_interval_sec=5.0,
                jitter_ratio=jr,
                shift_after_sec=65.0,  # allows steady 0.5 Hz peak on boot, then automatic or manual shift to 0.2 Hz
            )
            self.syn_gen = SynFloodGenerator(rate_hz=26.0)

            start_ts = now - max(0.0, float(prewarm_sec))
            for gen in self._active_generators(scenario):
                gen.reset(start_ts)

            # Immediately synthesize historical buffer so charts are populated on first paint
            if prewarm_sec > 0:
                warm_batch: List[PacketEvent] = []
                for gen in self._active_generators(scenario):
                    warm_batch.extend(gen.generate_until(now))
                warm_batch.sort(key=lambda p: p.timestamp)
                filtered = [p for p in warm_batch if not self._is_blocked(p.src_ip)]
                if filtered:
                    self._emitted_count += len(filtered)
                    self._emit_callback(filtered)

            self._stop_event.clear()
            self.running = True
            self._thread = threading.Thread(target=self._run_loop, name="spectral-sim", daemon=True)
            self._thread.start()
            return self.get_state()

    def stop(self) -> dict:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.5)
        with self._lock:
            self._thread = None
            self.running = False
            return self.get_state()

    def trigger_c2_shift(self, target_interval_sec: float | None = None) -> dict:
        with self._lock:
            new_interval = self.c2_gen.trigger_shift(target_interval_sec)
            return {
                "interval_sec": round(new_interval, 2),
                "freq_hz": self.c2_gen.current_freq_hz,
                "shifted": self.c2_gen.shifted,
            }

    def _run_loop(self) -> None:
        while not self._stop_event.wait(0.10):
            now = time.time()
            batch: List[PacketEvent] = []
            with self._lock:
                for gen in self._active_generators(self.scenario):
                    batch.extend(gen.generate_until(now))
            if not batch:
                continue
            batch.sort(key=lambda p: p.timestamp)
            filtered = [p for p in batch if not self._is_blocked(p.src_ip)]
            if filtered:
                with self._lock:
                    self._emitted_count += len(filtered)
                self._emit_callback(filtered)

    def get_state(self) -> dict:
        with self._lock:
            return {
                "running": self.running,
                "scenario": self.scenario,
                "emitted_packets": self._emitted_count,
                "c2_interval_sec": round(self.c2_gen.current_interval_sec, 2),
                "c2_freq_hz": self.c2_gen.current_freq_hz,
                "c2_shifted": self.c2_gen.shifted,
                "c2_jitter_pct": round(self.c2_gen.jitter_ratio * 100),
            }
