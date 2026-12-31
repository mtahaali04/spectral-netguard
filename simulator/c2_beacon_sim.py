"""Periodic + 20%–40% jittered C2 beacon simulator with mid-run frequency shift."""

from __future__ import annotations

import random
from typing import List, Tuple

from core.capture import PacketEvent, TCP_ACK, TCP_PSH


class C2BeaconGenerator:
    """Emits correlated jittered C2 beacons with configurable mid-run interval shift."""

    def __init__(
        self,
        initial_interval_sec: float = 2.0,
        shifted_interval_sec: float = 5.0,
        jitter_ratio: float = 0.28,
        shift_after_sec: float = 32.0,
        dst_ip: str = "185.220.101.42",
        dst_port: int = 443,
        hosts: Tuple[str, ...] = ("10.20.4.18", "10.20.4.22"),
        seed: int | None = None,
    ) -> None:
        self.initial_interval_sec = max(0.5, float(initial_interval_sec))
        self.shifted_interval_sec = max(0.5, float(shifted_interval_sec))
        self.jitter_ratio = max(0.0, min(0.45, float(jitter_ratio)))
        self.shift_after_sec = float(shift_after_sec)
        self.dst_ip = dst_ip
        self.dst_port = int(dst_port)
        self.hosts = hosts
        self._rng = random.Random(seed)
        self.shifted = False
        self._auto_shift_done = False
        self._start_ts: float = 0.0
        self._next_ts: dict[str, float] = {}

    @property
    def current_interval_sec(self) -> float:
        return self.shifted_interval_sec if self.shifted else self.initial_interval_sec

    @property
    def current_freq_hz(self) -> float:
        return round(1.0 / max(self.current_interval_sec, 1e-6), 4)

    def reset(self, start_ts: float) -> None:
        self._start_ts = start_ts
        self.shifted = False
        self._auto_shift_done = False
        self._next_ts = {
            host: start_ts + 0.15 * (idx + 1)
            for idx, host in enumerate(self.hosts)
        }

    def trigger_shift(self, target_interval_sec: float | None = None) -> float:
        """Toggle (or set) the beacon interval mid-run so STFT visibly tracks the shift."""
        self._auto_shift_done = True
        if target_interval_sec is not None:
            self.shifted = abs(target_interval_sec - self.initial_interval_sec) > 0.1
            if self.shifted:
                self.shifted_interval_sec = max(0.5, float(target_interval_sec))
        else:
            self.shifted = not self.shifted
        return self.current_interval_sec

    def generate_until(self, now_ts: float) -> List[PacketEvent]:
        if not self._next_ts:
            self.reset(now_ts)

        emitted: List[PacketEvent] = []
        for idx, host in enumerate(self.hosts):
            next_t = self._next_ts[host]
            while next_t <= now_ts:
                # Automatic scheduled shift fires once during initial phase unless manually toggled
                if (
                    not self._auto_shift_done
                    and not self.shifted
                    and self.shift_after_sec > 0
                    and (next_t - self._start_ts) >= self.shift_after_sec
                ):
                    self.shifted = True
                    self._auto_shift_done = True

                # Consistent small beacon payload fingerprint (148-156 B)
                size = 148 + idx * 4 + self._rng.randint(0, 4)
                sport = self._rng.randint(50000, 62000)
                emitted.append(
                    PacketEvent(
                        timestamp=next_t,
                        src_ip=host,
                        dst_ip=self.dst_ip,
                        src_port=sport,
                        dst_port=self.dst_port,
                        protocol="TCP",
                        length=size,
                        tcp_flags=TCP_PSH | TCP_ACK,
                        source="sim",
                    )
                )
                interval = self.current_interval_sec
                jitter = self._rng.uniform(-self.jitter_ratio, self.jitter_ratio) * interval
                next_t += max(0.25, interval + jitter)
            self._next_ts[host] = next_t

        return emitted
