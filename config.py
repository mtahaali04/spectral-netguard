"""Central configuration for Spectral NetGuard."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Tuple

# Server & Telemetry Loop
HOST = "127.0.0.1"
PORT = 5000
TELEMETRY_INTERVAL_SEC = 0.35
AUTO_START_SIM = True
DEFAULT_SCENARIO = "combined"

# Sampling & Spectral Analysis Defaults
DEFAULT_FS = 10.0  # Hz (0.1 s bins; Nyquist = 5.0 Hz)
DEFAULT_WINDOW_SEC = 60.0  # Micro window default (seconds)
MACRO_WINDOW_SEC = 300.0  # Macro window preset for slow beacons (T=30s+)
MAX_WINDOW_SEC = 300.0
DEFAULT_NPERSEG = 128
DEFAULT_NOVERLAP = 96
STFT_NPERSEG = 64
STFT_NOVERLAP = 52
DEFAULT_SIGNAL_METRIC = "count"  # "count" | "bytes"

# DSP Filter Lab Defaults
DEFAULT_FILTER_TYPE = "none"  # "none" | "lowpass" | "highpass" | "bandpass" | "bandstop"
DEFAULT_LOW_CUT = 0.08  # Hz
DEFAULT_HIGH_CUT = 2.5  # Hz
DEFAULT_FILTER_ORDER = 4
DEFAULT_DETREND = "linear"  # "none" | "mean" | "linear"
DEFAULT_WINDOW_FN = "hann"  # "hann" | "hamming" | "blackman" | "flattop" | "rect"
DEFAULT_SPECTRUM_METHOD = "welch"  # "welch" | "fft" | "lomb_scargle"

# Flow Tracking Bounds
FLOW_MAX_EVENTS = 2048
GLOBAL_MAX_EVENTS = 16384
MAX_ACTIVE_FLOWS = 250
FLOW_IDLE_TIMEOUT_SEC = 360.0

# Detection Thresholds
P_SCORE_WARNING = 50.0
P_SCORE_CRITICAL = 68.0
MIN_PACKETS_FOR_SCORING = 6
SYN_FLOOD_RATE_THRESHOLD = 15.0  # SYN-only packets/sec
SYN_ACK_RATIO_THRESHOLD = 4.0  # SYN / max(SYN-ACK, 1)
DBSCAN_EPS = 0.85
DBSCAN_MIN_SAMPLES = 2

# Containment Safety Whitelist
PROTECTED_CIDRS: Tuple[str, ...] = (
    "127.0.0.0/8",
    "::1/128",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "0.0.0.0/32",
)


def discover_local_ips() -> Tuple[str, ...]:
    """Best-effort discovery of local host IP addresses to protect from containment."""
    ips = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addr = info[4][0]
            if addr:
                ips.add(addr.split("%")[0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.2)
            sock.connect(("192.0.2.1", 80))
            ips.add(sock.getsockname()[0])
    except OSError:
        pass
    return tuple(sorted(ips))


@dataclass(frozen=True)
class AppConfig:
    """Immutable snapshot of application defaults."""

    fs: float = DEFAULT_FS
    window_sec: float = DEFAULT_WINDOW_SEC
    nperseg: int = DEFAULT_NPERSEG
    noverlap: int = DEFAULT_NOVERLAP
    stft_nperseg: int = STFT_NPERSEG
    stft_noverlap: int = STFT_NOVERLAP
    telemetry_interval_sec: float = TELEMETRY_INTERVAL_SEC
    p_score_warning: float = P_SCORE_WARNING
    p_score_critical: float = P_SCORE_CRITICAL
    min_packets_for_scoring: int = MIN_PACKETS_FOR_SCORING
    syn_flood_rate_threshold: float = SYN_FLOOD_RATE_THRESHOLD
    syn_ack_ratio_threshold: float = SYN_ACK_RATIO_THRESHOLD
    dbscan_eps: float = DBSCAN_EPS
    dbscan_min_samples: int = DBSCAN_MIN_SAMPLES
    protected_cidrs: Tuple[str, ...] = field(default_factory=lambda: PROTECTED_CIDRS)
