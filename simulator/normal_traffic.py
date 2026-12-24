"""Poisson/randomized human-like HTTPS/DNS/HTTP3 background traffic generator."""

from __future__ import annotations

import random
from typing import List, Tuple

from core.capture import PacketEvent, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN


class NormalTrafficGenerator:
    """Emits realistic Poisson-arrival web browsing & DNS traffic."""

    CLIENTS: Tuple[str, ...] = ("10.20.4.12", "10.20.4.15", "10.20.4.31")
    DESTINATIONS: Tuple[Tuple[str, int, str], ...] = (
        ("93.184.216.34", 443, "TCP"),
        ("151.101.1.140", 443, "TCP"),
        ("1.1.1.1", 53, "UDP"),
        ("8.8.8.8", 53, "UDP"),
        ("104.16.132.229", 443, "UDP"),
    )

    def __init__(self, rate_hz: float = 2.6, seed: int | None = None) -> None:
        self.rate_hz = max(0.2, float(rate_hz))
        self._rng = random.Random(seed)
        self._next_ts: float | None = None

    def reset(self, start_ts: float) -> None:
        self._next_ts = start_ts + self._rng.expovariate(self.rate_hz)

    def _emit_one(self, ts: float) -> List[PacketEvent]:
        src = self._rng.choice(self.CLIENTS)
        dst, dport, proto = self._rng.choice(self.DESTINATIONS)
        sport = self._rng.randint(49152, 65500)
        events: List[PacketEvent] = []

        if proto == "TCP":
            r = self._rng.random()
            if r < 0.20:
                # Normal TCP handshake pair (SYN + SYN-ACK) keeps ratio near 1.0
                events.append(PacketEvent(ts, src, dst, sport, dport, "TCP", 74, TCP_SYN, "sim"))
                events.append(PacketEvent(ts + 0.015, dst, src, dport, sport, "TCP", 74, TCP_SYN | TCP_ACK, "sim"))
            elif r < 0.90:
                flags = TCP_PSH | TCP_ACK if self._rng.random() < 0.65 else TCP_ACK
                size = self._rng.randint(96, 1460)
                events.append(PacketEvent(ts, src, dst, sport, dport, "TCP", size, flags, "sim"))
            else:
                events.append(PacketEvent(ts, src, dst, sport, dport, "TCP", 66, TCP_FIN | TCP_ACK, "sim"))
        else:
            size = self._rng.randint(68, 260) if dport == 53 else self._rng.randint(240, 1250)
            events.append(PacketEvent(ts, src, dst, sport, dport, "UDP", size, 0, "sim"))

        return events

    def generate_until(self, now_ts: float) -> List[PacketEvent]:
        if self._next_ts is None:
            self.reset(now_ts)
        emitted: List[PacketEvent] = []
        assert self._next_ts is not None
        while self._next_ts <= now_ts:
            emitted.extend(self._emit_one(self._next_ts))
            self._next_ts += self._rng.expovariate(self.rate_hz)
        return emitted
