"""Controlled volumetric TCP SYN flood burst generator."""

from __future__ import annotations

import random
from typing import List

from core.capture import PacketEvent, TCP_SYN


class SynFloodGenerator:
    """Generates high-rate SYN-only bursts with abnormal SYN/SYN-ACK ratio."""

    def __init__(
        self,
        src_ip: str = "198.51.100.77",
        dst_ip: str = "10.20.0.10",
        dst_port: int = 80,
        rate_hz: float = 28.0,
        seed: int | None = None,
    ) -> None:
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = int(dst_port)
        self.rate_hz = max(5.0, float(rate_hz))
        self._rng = random.Random(seed)
        self._next_ts: float | None = None

    def reset(self, start_ts: float) -> None:
        self._next_ts = start_ts

    def generate_until(self, now_ts: float) -> List[PacketEvent]:
        if self._next_ts is None:
            self.reset(now_ts)
        emitted: List[PacketEvent] = []
        assert self._next_ts is not None
        mean_dt = 1.0 / self.rate_hz
        while self._next_ts <= now_ts:
            sport = self._rng.randint(1024, 65500)
            emitted.append(
                PacketEvent(
                    timestamp=self._next_ts,
                    src_ip=self.src_ip,
                    dst_ip=self.dst_ip,
                    src_port=sport,
                    dst_port=self.dst_port,
                    protocol="TCP",
                    length=60,
                    tcp_flags=TCP_SYN,
                    source="sim",
                )
            )
            self._next_ts += self._rng.uniform(0.55 * mean_dt, 1.45 * mean_dt)
        return emitted
