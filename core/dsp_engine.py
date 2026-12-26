"""Digital Signal Processing engine for network telemetry.

Implements detrending, windowing, Raw FFT, Welch PSD, Lomb-Scargle periodogram,
Butterworth zero-phase SOS filtering, STFT spectrogram, spectral entropy, and
autocorrelation. Uses SciPy when installed, with exact analytical pure-NumPy
implementations so all algorithms run reliably with zero extra dependencies.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

import numpy as np

from config import (
    DEFAULT_DETREND,
    DEFAULT_FILTER_ORDER,
    DEFAULT_FILTER_TYPE,
    DEFAULT_FS,
    DEFAULT_HIGH_CUT,
    DEFAULT_LOW_CUT,
    DEFAULT_NOVERLAP,
    DEFAULT_NPERSEG,
    DEFAULT_SPECTRUM_METHOD,
    DEFAULT_WINDOW_FN,
    DEFAULT_WINDOW_SEC,
    MAX_WINDOW_SEC,
    STFT_NOVERLAP,
    STFT_NPERSEG,
)

try:
    from scipy import signal as sp_signal  # type: ignore

    HAS_SCIPY = True
except Exception:
    HAS_SCIPY = False
    sp_signal = None

VALID_WINDOWS = ("hann", "hamming", "blackman", "flattop", "rect")
VALID_DETRENDS = ("none", "mean", "linear")
VALID_FILTERS = ("none", "lowpass", "highpass", "bandpass", "bandstop")
VALID_METHODS = ("welch", "fft", "lomb_scargle")


@dataclass
class DSPConfig:
    fs: float = DEFAULT_FS
    window_sec: float = DEFAULT_WINDOW_SEC
    window_fn: str = DEFAULT_WINDOW_FN
    detrend: str = DEFAULT_DETREND
    spectrum_method: str = DEFAULT_SPECTRUM_METHOD
    filter_type: str = DEFAULT_FILTER_TYPE
    low_cut: float = DEFAULT_LOW_CUT
    high_cut: float = DEFAULT_HIGH_CUT
    filter_order: int = DEFAULT_FILTER_ORDER
    nperseg: int = DEFAULT_NPERSEG
    noverlap: int = DEFAULT_NOVERLAP
    stft_nperseg: int = STFT_NPERSEG
    stft_noverlap: int = STFT_NOVERLAP
    signal_metric: str = "count"

    def normalized(self) -> "DSPConfig":
        fs = float(np.clip(self.fs, 2.0, 50.0))
        nyq = fs / 2.0
        window_sec = float(np.clip(self.window_sec, 10.0, MAX_WINDOW_SEC))
        window_fn = self.window_fn if self.window_fn in VALID_WINDOWS else DEFAULT_WINDOW_FN
        detrend = self.detrend if self.detrend in VALID_DETRENDS else DEFAULT_DETREND
        spectrum_method = self.spectrum_method if self.spectrum_method in VALID_METHODS else DEFAULT_SPECTRUM_METHOD
        filter_type = self.filter_type if self.filter_type in VALID_FILTERS else DEFAULT_FILTER_TYPE
        low_cut = float(np.clip(self.low_cut, 0.01, nyq * 0.90))
        high_cut = float(np.clip(self.high_cut, 0.05, nyq * 0.96))
        if filter_type in ("bandpass", "bandstop") and low_cut >= high_cut:
            high_cut = min(nyq * 0.96, low_cut + max(0.1, nyq * 0.08))
            low_cut = max(0.01, min(low_cut, high_cut - 0.05))
        filter_order = int(np.clip(self.filter_order, 1, 6))
        nperseg = int(np.clip(self.nperseg, 32, 1024))
        noverlap = int(np.clip(self.noverlap, 0, nperseg - 1))
        stft_nperseg = int(np.clip(self.stft_nperseg, 16, 256))
        stft_noverlap = int(np.clip(self.stft_noverlap, 0, stft_nperseg - 1))
        signal_metric = self.signal_metric if self.signal_metric in ("count", "bytes") else "count"
        return DSPConfig(
            fs=fs,
            window_sec=window_sec,
            window_fn=window_fn,
            detrend=detrend,
            spectrum_method=spectrum_method,
            filter_type=filter_type,
            low_cut=low_cut,
            high_cut=high_cut,
            filter_order=filter_order,
            nperseg=nperseg,
            noverlap=noverlap,
            stft_nperseg=stft_nperseg,
            stft_noverlap=stft_noverlap,
            signal_metric=signal_metric,
        )

    def to_dict(self) -> dict:
        return {
            "fs": self.fs,
            "window_sec": self.window_sec,
            "window_fn": self.window_fn,
            "detrend": self.detrend,
            "spectrum_method": self.spectrum_method,
            "filter_type": self.filter_type,
            "low_cut": round(self.low_cut, 3),
            "high_cut": round(self.high_cut, 3),
            "filter_order": self.filter_order,
            "nperseg": self.nperseg,
            "noverlap": self.noverlap,
            "stft_nperseg": self.stft_nperseg,
            "stft_noverlap": self.stft_noverlap,
            "signal_metric": self.signal_metric,
        }


def detrend_signal(x: np.ndarray, mode: str = "linear") -> np.ndarray:
    """Remove DC offset or best-fit linear trend from a 1D signal."""
    arr = np.asarray(x, dtype=np.float64)
    if arr.size == 0 or mode == "none":
        return arr.copy()
    if mode == "mean" or arr.size < 2:
        return arr - float(np.mean(arr))
    if mode == "linear":
        t = np.arange(arr.size, dtype=np.float64)
        t_mean = float(np.mean(t))
        x_mean = float(np.mean(arr))
        dt = t - t_mean
        denom = float(np.dot(dt, dt))
        if denom <= 1e-12:
            return arr - x_mean
        slope = float(np.dot(dt, arr - x_mean)) / denom
        return arr - (slope * dt + x_mean)
    raise ValueError(f"Unsupported detrend mode: {mode}")


def get_window(name: str, n: int) -> np.ndarray:
    """Generate a symmetric spectral analysis window of length n."""
    if n <= 0:
        return np.array([], dtype=np.float64)
    if n == 1:
        return np.ones(1, dtype=np.float64)
    key = (name or "hann").lower()
    if key == "rect":
        return np.ones(n, dtype=np.float64)
    if key == "hann":
        return np.hanning(n)
    if key == "hamming":
        return np.hamming(n)
    if key == "blackman":
        return np.blackman(n)
    if key == "flattop":
        # Standard 5-term ISO flat-top window coefficients
        idx = np.arange(n, dtype=np.float64)
        theta = (2.0 * math.pi * idx) / (n - 1)
        a0, a1, a2, a3, a4 = 0.21557895, 0.41663158, 0.277263158, 0.083578947, 0.006947368
        return a0 - a1 * np.cos(theta) + a2 * np.cos(2 * theta) - a3 * np.cos(3 * theta) + a4 * np.cos(4 * theta)
    raise ValueError(f"Unsupported window function: {name}")


# ---------------------------------------------------------------------------
# Pure-NumPy Butterworth SOS Filter Designer & Zero-Phase Filter (sosfiltfilt)
# ---------------------------------------------------------------------------

def _analog_butterworth_poles(order: int) -> np.ndarray:
    """Left-half-plane unit-circle analog Butterworth prototype poles."""
    k = np.arange(order, dtype=np.float64)
    angles = math.pi * (2.0 * k + order + 1.0) / (2.0 * order)
    return np.exp(1j * angles)


def _zpk_to_sos(zeros: np.ndarray, poles: np.ndarray, gain: float) -> np.ndarray:
    """Pair conjugate roots into numerically stable Second-Order Sections (M, 6)."""
    def _split_roots(roots: np.ndarray) -> Tuple[List[complex], List[float]]:
        used = np.zeros(len(roots), dtype=bool)
        pairs: List[complex] = []
        reals: List[float] = []
        for i in range(len(roots)):
            if used[i]:
                continue
            r = roots[i]
            if abs(r.imag) > 1e-8:
                # Find closest conjugate partner
                best_j = -1
                best_d = 1e18
                for j in range(i + 1, len(roots)):
                    if not used[j] and abs(roots[j] - np.conj(r)) < best_d:
                        best_d = abs(roots[j] - np.conj(r))
                        best_j = j
                if best_j >= 0:
                    used[i] = used[best_j] = True
                    pairs.append(r)
                    continue
            used[i] = True
            reals.append(float(r.real))
        return pairs, reals

    p_pairs, p_reals = _split_roots(poles)
    z_pairs, z_reals = _split_roots(zeros)

    # Combine leftover reals into pairs
    p_quads: List[Tuple[float, float]] = [(-2.0 * p.real, float(p.real * p.real + p.imag * p.imag)) for p in p_pairs]
    for i in range(0, len(p_reals), 2):
        r1 = p_reals[i]
        if i + 1 < len(p_reals):
            r2 = p_reals[i + 1]
            p_quads.append((-(r1 + r2), r1 * r2))
        else:
            p_quads.append((-r1, 0.0))

    z_quads: List[Tuple[float, float]] = [(-2.0 * z.real, float(z.real * z.real + z.imag * z.imag)) for z in z_pairs]
    for i in range(0, len(z_reals), 2):
        r1 = z_reals[i]
        if i + 1 < len(z_reals):
            r2 = z_reals[i + 1]
            z_quads.append((-(r1 + r2), r1 * r2))
        else:
            z_quads.append((-r1, 0.0))

    n_sec = max(len(p_quads), len(z_quads))
    while len(p_quads) < n_sec:
        p_quads.append((0.0, 0.0))
    while len(z_quads) < n_sec:
        z_quads.append((0.0, 0.0))

    # Order sections by ascending pole radius for optimal dynamic range
    p_quads.sort(key=lambda ab: ab[1])
    sos = np.zeros((n_sec, 6), dtype=np.float64)
    for i in range(n_sec):
        b1, b2 = z_quads[i]
        a1, a2 = p_quads[i]
        sos[i] = [1.0, b1, b2, 1.0, a1, a2]
    sos[0, :3] *= float(np.real(gain))
    return sos


def _design_butterworth_sos_numpy(
    order: int, cutoff: Union[float, Tuple[float, float]], fs: float, btype: str
) -> np.ndarray:
    """Exact analog-prototype -> bilinear-transform Butterworth SOS designer."""
    nyq = fs / 2.0
    p_proto = _analog_butterworth_poles(order)
    z_proto = np.array([], dtype=np.complex128)
    k_proto = 1.0

    # Frequency pre-warping with fs_norm = 2.0
    fs_norm = 2.0

    if btype in ("lowpass", "highpass"):
        wn = float(np.clip(float(cutoff) / nyq, 0.004, 0.985))
        warped = 2.0 * fs_norm * math.tan(math.pi * wn / 2.0)
        if btype == "lowpass":
            z_s = z_proto
            p_s = p_proto * warped
            k_s = k_proto * (warped ** len(p_proto))
        else:  # highpass
            z_s = np.zeros(len(p_proto), dtype=np.complex128)
            p_s = warped / p_proto
            k_s = k_proto * float(np.real(np.prod(-1.0 / p_proto)))
    elif btype in ("bandpass", "bandstop"):
        lo, hi = cutoff  # type: ignore[misc]
        w1 = float(np.clip(float(lo) / nyq, 0.004, 0.97))
        w2 = float(np.clip(float(hi) / nyq, w1 + 0.01, 0.985))
        wa1 = 2.0 * fs_norm * math.tan(math.pi * w1 / 2.0)
        wa2 = 2.0 * fs_norm * math.tan(math.pi * w2 / 2.0)
        bw = wa2 - wa1
        wo = math.sqrt(wa1 * wa2)
        if btype == "bandpass":
            tmp = p_proto * (bw / 2.0)
            disc = np.sqrt(tmp * tmp - wo * wo + 0j)
            p_s = np.concatenate([tmp + disc, tmp - disc])
            z_s = np.zeros(len(p_proto), dtype=np.complex128)
            k_s = k_proto * (bw ** len(p_proto))
        else:  # bandstop
            tmp = (bw / 2.0) / p_proto
            disc = np.sqrt(tmp * tmp - wo * wo + 0j)
            p_s = np.concatenate([tmp + disc, tmp - disc])
            z_s = np.concatenate([1j * wo * np.ones(len(p_proto)), -1j * wo * np.ones(len(p_proto))])
            k_s = k_proto * float(np.real(np.prod(-1.0 / p_proto)))
    else:
        raise ValueError(f"Unsupported filter type: {btype}")

    # Bilinear transform: s -> 2*fs_norm*(z-1)/(z+1)
    c = 2.0 * fs_norm
    z_d = (c + z_s) / (c - z_s) if z_s.size else np.array([], dtype=np.complex128)
    p_d = (c + p_s) / (c - p_s)
    # Pad zeros at z = -1 for degree difference
    deg_diff = len(p_s) - len(z_s)
    if deg_diff > 0:
        z_d = np.concatenate([z_d, -np.ones(deg_diff, dtype=np.complex128)])
    k_d = k_s * np.prod(c - z_s) / np.prod(c - p_s)
    return _zpk_to_sos(z_d, p_d, float(np.real(k_d)))


def design_butterworth_sos(
    order: int, cutoff: Union[float, Tuple[float, float]], fs: float, btype: str = "lowpass"
) -> np.ndarray:
    """Design a Butterworth IIR filter in Second-Order Sections form."""
    order = int(np.clip(order, 1, 6))
    nyq = fs / 2.0
    if HAS_SCIPY and sp_signal is not None:
        if btype in ("lowpass", "highpass"):
            wn = float(np.clip(float(cutoff) / nyq, 0.004, 0.985))
            return np.asarray(sp_signal.butter(order, wn, btype=btype, output="sos"), dtype=np.float64)
        lo, hi = cutoff  # type: ignore[misc]
        w1 = float(np.clip(float(lo) / nyq, 0.004, 0.97))
        w2 = float(np.clip(float(hi) / nyq, w1 + 0.01, 0.985))
        return np.asarray(sp_signal.butter(order, [w1, w2], btype=btype, output="sos"), dtype=np.float64)
    return _design_butterworth_sos_numpy(order, cutoff, fs, btype)


def _sosfilt_1d(sos: np.ndarray, x: np.ndarray) -> np.ndarray:
    """Direct Form II transposed SOS cascade filter."""
    y = np.asarray(x, dtype=np.float64).copy()
    n = y.size
    for row in sos:
        b0, b1, b2, _a0, a1, a2 = row
        out = np.empty(n, dtype=np.float64)
        z1 = 0.0
        z2 = 0.0
        for i in range(n):
            xi = y[i]
            yi = b0 * xi + z1
            z1 = b1 * xi - a1 * yi + z2
            z2 = b2 * xi - a2 * yi
            out[i] = yi
        y = out
    return y


def _sosfiltfilt_numpy(sos: np.ndarray, x: np.ndarray) -> np.ndarray:
    """Zero-phase forward-backward SOS filtering with odd-reflected boundary padding."""
    arr = np.asarray(x, dtype=np.float64)
    n = arr.size
    if n < 4:
        return arr.copy()
    padlen = min(n - 1, 3 * (2 * sos.shape[0] + 1))
    if padlen > 0:
        left_pad = 2.0 * arr[0] - arr[padlen:0:-1]
        right_pad = 2.0 * arr[-1] - arr[-2 : -padlen - 2 : -1]
        ext = np.concatenate([left_pad, arr, right_pad])
    else:
        ext = arr.copy()
    fwd = _sosfilt_1d(sos, ext)
    bwd = _sosfilt_1d(sos, fwd[::-1])[::-1]
    if padlen > 0:
        return bwd[padlen:-padlen]
    return bwd


def apply_butterworth(
    x: np.ndarray,
    fs: float,
    filter_type: str = "none",
    low_cut: float = DEFAULT_LOW_CUT,
    high_cut: float = DEFAULT_HIGH_CUT,
    order: int = DEFAULT_FILTER_ORDER,
) -> np.ndarray:
    """Apply zero-phase Butterworth filtering to a 1D signal."""
    arr = np.asarray(x, dtype=np.float64)
    if arr.size < 8 or filter_type == "none":
        return arr.copy()

    nyq = fs / 2.0
    if filter_type == "lowpass":
        cutoff: Union[float, Tuple[float, float]] = float(np.clip(high_cut, 0.005 * nyq, 0.98 * nyq))
    elif filter_type == "highpass":
        cutoff = float(np.clip(low_cut, 0.005 * nyq, 0.98 * nyq))
    elif filter_type in ("bandpass", "bandstop"):
        lo = float(np.clip(low_cut, 0.005 * nyq, 0.95 * nyq))
        hi = float(np.clip(high_cut, lo + 0.01 * nyq, 0.98 * nyq))
        cutoff = (lo, hi)
    else:
        return arr.copy()

    sos = design_butterworth_sos(order=order, cutoff=cutoff, fs=fs, btype=filter_type)
    if HAS_SCIPY and sp_signal is not None:
        padlen = min(arr.size - 1, 3 * (2 * sos.shape[0] + 1))
        return np.asarray(sp_signal.sosfiltfilt(sos, arr, padlen=padlen), dtype=np.float64)
    return _sosfiltfilt_numpy(sos, arr)


def _psd_to_db(psd: np.ndarray, floor: float = 1e-12) -> np.ndarray:
    return 10.0 * np.log10(np.maximum(psd, floor))


def compute_raw_fft(
    x: np.ndarray, fs: float, window: str = "hann", detrend: str = "linear"
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Compute one-sided windowed FFT power spectral density."""
    arr = detrend_signal(x, detrend)
    n = arr.size
    if n < 2:
        return np.array([0.0]), np.array([0.0]), np.array([-120.0])
    w = get_window(window, n)
    w_energy = float(np.sum(w * w))
    if w_energy <= 1e-15:
        w_energy = float(n)
    spec = np.fft.rfft(arr * w)
    psd = (np.abs(spec) ** 2) / (fs * w_energy)
    if n % 2 == 0 and psd.size > 2:
        psd[1:-1] *= 2.0
    elif n % 2 == 1 and psd.size > 1:
        psd[1:] *= 2.0
    freqs = np.fft.rfftfreq(n, d=1.0 / fs)
    return freqs, psd, _psd_to_db(psd)


def compute_welch_psd(
    x: np.ndarray,
    fs: float,
    nperseg: int = DEFAULT_NPERSEG,
    noverlap: int = DEFAULT_NOVERLAP,
    window: str = "hann",
    detrend: str = "linear",
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Compute Welch's averaged periodogram PSD with exact power normalization."""
    arr = np.asarray(x, dtype=np.float64)
    n = arr.size
    if n < 4:
        return np.array([0.0]), np.array([0.0]), np.array([-120.0])

    seg_len = min(max(int(nperseg), 8), n)
    ovlp = min(max(int(noverlap), 0), seg_len - 1)
    step = seg_len - ovlp
    w = get_window(window, seg_len)
    w_energy = float(np.sum(w * w))
    if w_energy <= 1e-15:
        w_energy = float(seg_len)

    segments = []
    start = 0
    while start + seg_len <= n:
        seg = detrend_signal(arr[start : start + seg_len], detrend)
        spec = np.fft.rfft(seg * w)
        seg_psd = (np.abs(spec) ** 2) / (fs * w_energy)
        segments.append(seg_psd)
        start += step

    if not segments:
        return compute_raw_fft(arr, fs, window=window, detrend=detrend)

    psd = np.mean(np.vstack(segments), axis=0)
    if seg_len % 2 == 0 and psd.size > 2:
        psd[1:-1] *= 2.0
    elif seg_len % 2 == 1 and psd.size > 1:
        psd[1:] *= 2.0
    freqs = np.fft.rfftfreq(seg_len, d=1.0 / fs)
    return freqs, psd, _psd_to_db(psd)


def compute_lomb_scargle(
    times: np.ndarray,
    values: np.ndarray,
    freqs: Optional[np.ndarray] = None,
    f_min: float = 0.05,
    f_max: float = 5.0,
    n_freqs: int = 256,
) -> Tuple[np.ndarray, np.ndarray]:
    """Compute normalized Lomb-Scargle periodogram for irregularly sampled events.

    If values have near-zero variance (e.g., constant-size C2 beacon heartbeats),
    computes the point-process Bartlett periodogram |(1/N) * sum(e^{-j*2pi*f*t})|^2
    so periodic pulse trains still produce a sharp normalized peak in [0, 1].
    """
    t = np.asarray(times, dtype=np.float64)
    y = np.asarray(values, dtype=np.float64)
    if freqs is None:
        freqs = np.linspace(max(f_min, 0.01), max(f_max, f_min + 0.1), max(int(n_freqs), 32))
    else:
        freqs = np.asarray(freqs, dtype=np.float64)

    if t.size < 3:
        return freqs, np.zeros_like(freqs, dtype=np.float64)

    t = t - float(t[0])
    omega = 2.0 * math.pi * freqs

    y_std = float(np.std(y)) if y.size == t.size else 0.0
    if y_std < 1e-9:
        # Constant-amplitude point process -> Bartlett timing periodogram
        phase = omega[:, None] * t[None, :]
        c_sum = np.sum(np.cos(phase), axis=1)
        s_sum = np.sum(np.sin(phase), axis=1)
        power = (c_sum * c_sum + s_sum * s_sum) / float(t.size * t.size)
        return freqs, np.clip(power, 0.0, 1.0)

    y_centered = y - float(np.mean(y))
    y_var = float(np.sum(y_centered * y_centered))
    if y_var <= 1e-15:
        return freqs, np.zeros_like(freqs, dtype=np.float64)

    # Exact vectorized Scargle (1982) periodogram
    two_wt = 2.0 * omega[:, None] * t[None, :]
    sin_2wt = np.sum(np.sin(two_wt), axis=1)
    cos_2wt = np.sum(np.cos(two_wt), axis=1)
    tau = 0.5 * np.arctan2(sin_2wt, cos_2wt) / np.maximum(omega, 1e-12)

    theta = omega[:, None] * (t[None, :] - tau[:, None])
    cos_th = np.cos(theta)
    sin_th = np.sin(theta)

    cos_num = np.dot(cos_th, y_centered)
    sin_num = np.dot(sin_th, y_centered)
    cos_den = np.maximum(np.sum(cos_th * cos_th, axis=1), 1e-12)
    sin_den = np.maximum(np.sum(sin_th * sin_th, axis=1), 1e-12)

    power = ((cos_num * cos_num) / cos_den + (sin_num * sin_num) / sin_den) / y_var
    return freqs, np.clip(power, 0.0, 1.0)


def compute_stft(
    x: np.ndarray,
    fs: float,
    nperseg: int = STFT_NPERSEG,
    noverlap: int = STFT_NOVERLAP,
    window: str = "hann",
    detrend: str = "linear",
) -> dict:
    """Compute Short-Time Fourier Transform spectrogram matrix (freq x time)."""
    arr = np.asarray(x, dtype=np.float64)
    n = arr.size
    if n < 8:
        return {"times": [], "freqs": [], "power_db": [], "magnitude": []}

    seg_len = min(max(int(nperseg), 8), n)
    ovlp = min(max(int(noverlap), 0), seg_len - 1)
    step = max(1, seg_len - ovlp)
    w = get_window(window, seg_len)
    w_energy = float(np.sum(w * w)) or float(seg_len)

    freqs = np.fft.rfftfreq(seg_len, d=1.0 / fs)
    cols_mag: List[np.ndarray] = []
    cols_psd: List[np.ndarray] = []
    times: List[float] = []

    start = 0
    while start + seg_len <= n:
        seg = detrend_signal(arr[start : start + seg_len], detrend)
        spec = np.fft.rfft(seg * w)
        mag = np.abs(spec) / max(float(np.sum(w)), 1e-12)
        psd = (np.abs(spec) ** 2) / (fs * w_energy)
        if seg_len % 2 == 0 and psd.size > 2:
            psd[1:-1] *= 2.0
            mag[1:-1] *= 2.0
        cols_mag.append(mag)
        cols_psd.append(psd)
        center = (start + seg_len / 2.0 - n) / fs
        times.append(round(float(center), 2))
        start += step

    if not cols_psd:
        return {"times": [], "freqs": [], "power_db": [], "magnitude": []}

    psd_mat = np.stack(cols_psd, axis=1)  # shape (n_freq, n_time)
    mag_mat = np.stack(cols_mag, axis=1)
    db_mat = _psd_to_db(psd_mat, floor=1e-9)

    return {
        "times": times,
        "freqs": [round(float(f), 4) for f in freqs],
        "power_db": np.round(db_mat, 2).tolist(),
        "magnitude": np.round(mag_mat, 5).tolist(),
    }


def compute_spectral_entropy(psd: np.ndarray) -> float:
    """Normalized Shannon spectral entropy in [0, 1], excluding DC bin."""
    arr = np.asarray(psd, dtype=np.float64)
    if arr.size <= 2:
        return 1.0
    bins = np.maximum(arr[1:], 0.0)
    total = float(np.sum(bins))
    if total <= 1e-15:
        return 1.0
    p = bins / total
    p = p[p > 0]
    h = -float(np.sum(p * np.log(p)))
    h_max = math.log(float(bins.size))
    if h_max <= 1e-12:
        return 1.0
    return float(np.clip(h / h_max, 0.0, 1.0))


def compute_power_cepstrum(
    x: np.ndarray,
    fs: float,
    max_quefrency_sec: Optional[float] = None,
    window: str = "hann",
    detrend: str = "linear",
) -> dict:
    """Compute real Power Cepstrum irfft(log(|FFT|^2 + eps)) to expose fundamental periods.

    Harmonic combs (such as 0%-jitter periodic beacon trains) collapse into a single sharp
    quefrency spike at T0 = 1 / f0.
    """
    arr = detrend_signal(x, detrend)
    n = arr.size
    if n < 8 or float(np.std(arr)) < 1e-12:
        return {
            "quefrency_sec": [],
            "values": [],
            "peak_period_sec": 0.0,
            "peak_freq_hz": 0.0,
            "peak_val": 0.0,
            "peak_z": 0.0,
        }

    w = get_window(window, n)
    xw = arr * w
    n_fft = 1 << int(math.ceil(math.log2(max(2 * n, 256))))
    spec = np.fft.rfft(xw, n=n_fft)
    log_pow = np.log((np.abs(spec) ** 2) + 1e-12)
    cep = np.fft.irfft(log_pow, n=n_fft)

    window_sec = n / max(fs, 1e-6)
    max_q = float(max_quefrency_sec) if max_quefrency_sec is not None else min(60.0, max(12.0, window_sec * 0.48))
    min_idx = max(2, int(round(0.40 * fs)))
    max_idx = min(n_fft // 2 - 1, max(min_idx + 2, int(round(max_q * fs))))

    if max_idx <= min_idx:
        return {
            "quefrency_sec": [],
            "values": [],
            "peak_period_sec": 0.0,
            "peak_freq_hz": 0.0,
            "peak_val": 0.0,
            "peak_z": 0.0,
        }

    q_sub = np.arange(0, max_idx + 1, dtype=np.float64) / fs
    c_sub = cep[: max_idx + 1].copy()

    # Search above the low-quefrency liftering region (q >= 0.40 s)
    search = c_sub[min_idx:]
    rel_idx = int(np.argmax(search))
    peak_idx = min_idx + rel_idx
    peak_val = float(c_sub[peak_idx])
    peak_period = float(q_sub[peak_idx])
    peak_freq = (1.0 / peak_period) if peak_period > 1e-6 else 0.0

    med = float(np.median(search))
    std = float(np.std(search))
    peak_z = (peak_val - med) / max(std, 1e-9)

    # Zero out low-quefrency DC/envelope lobe only for clean chart display
    disp = c_sub.copy()
    disp[:min_idx] = 0.0

    # Downsample display curve gently if very dense while preserving exact peak
    if q_sub.size > 260:
        step = max(1, int(math.ceil(q_sub.size / 240.0)))
        idx_keep = np.unique(np.concatenate([np.arange(0, q_sub.size, step), np.array([peak_idx, q_sub.size - 1])]))
        q_out = q_sub[idx_keep]
        c_out = disp[idx_keep]
    else:
        q_out = q_sub
        c_out = disp

    return {
        "quefrency_sec": np.round(q_out, 3).tolist(),
        "values": np.round(c_out, 5).tolist(),
        "peak_period_sec": round(peak_period, 3),
        "peak_freq_hz": round(peak_freq, 4),
        "peak_val": round(peak_val, 5),
        "peak_z": round(float(peak_z), 2),
    }


def select_fundamental_frequency(
    freqs: np.ndarray,
    power_linear: np.ndarray,
    window_sec: float,
    cepstrum: Optional[dict] = None,
) -> Tuple[float, List[float]]:
    """Select true fundamental frequency f0 using harmonic-comb scoring & Power Cepstrum.

    Prevents exact (0%-jitter) periodic impulse trains from locking onto high-order
    Dirac-comb harmonics near Nyquist while leaving single-tone sinusoids untouched.
    """
    f = np.asarray(freqs, dtype=np.float64)
    p = np.asarray(power_linear, dtype=np.float64)
    if f.size < 2 or p.size != f.size:
        return 0.0, []

    start_i = 1 if float(f[0]) <= 1e-9 else 0
    if start_i >= f.size:
        return 0.0, []

    f_nz = f[start_i:]
    p_nz = np.maximum(p[start_i:], 0.0)
    f_max = float(f_nz[-1])
    p_max = float(np.max(p_nz))
    if p_max <= 1e-15:
        return 0.0, []

    p_med = max(float(np.median(p_nz)), 1e-15)
    df = float(np.median(np.diff(f_nz))) if f_nz.size > 1 else 0.02
    f_naive = float(f_nz[int(np.argmax(p_nz))])

    # Allow slower beacons when window holds >= 1.5 cycles (e.g., 0.025 Hz @ 60s, 0.015 Hz @ 180s+)
    f_min_valid = max(0.015, 1.5 / max(float(window_sec), 10.0))

    candidates: List[float] = [f_naive]
    for k in range(2, 26):
        sub_f = f_naive / float(k)
        if sub_f < f_min_valid:
            break
        candidates.append(sub_f)

    cep_period = 0.0
    cep_z = 0.0
    if cepstrum:
        cep_period = float(cepstrum.get("peak_period_sec", 0.0) or 0.0)
        cep_z = float(cepstrum.get("peak_z", 0.0) or 0.0)
        cep_f = float(cepstrum.get("peak_freq_hz", 0.0) or 0.0)
        if cep_z >= 2.8 and f_min_valid <= cep_f <= f_max:
            candidates.append(cep_f)

    def _local_peak(target_f: float) -> Tuple[float, float]:
        tol = max(1.6 * df, 0.045 * target_f)
        mask = np.abs(f_nz - target_f) <= tol
        if not np.any(mask):
            idx = int(np.argmin(np.abs(f_nz - target_f)))
            return float(f_nz[idx]), float(p_nz[idx])
        sub_idxs = np.where(mask)[0]
        rel = int(np.argmax(p_nz[sub_idxs]))
        best_i = int(sub_idxs[rel])
        return float(f_nz[best_i]), float(p_nz[best_i])

    # Deduplicate nearby candidates
    dedup: List[float] = []
    for cand in candidates:
        if cand < f_min_valid or cand > f_max:
            continue
        if not any(abs(cand - d) <= max(0.5 * df, 0.025 * d) for d in dedup):
            dedup.append(cand)

    # Cap strong_thresh at 0.75 * p_max so broad jittered Dirac combs (high median floor) never make strong_count == 0
    strong_thresh = min(0.75 * p_max, max(0.22 * p_max, 2.0 * p_med))
    best_f0 = f_naive
    best_score = -1.0

    for cand in dedup:
        snapped_f0, p0 = _local_peak(cand)
        if snapped_f0 < f_min_valid:
            continue
        t_cand = 1.0 / max(snapped_f0, 1e-6)
        cep_match = cep_period > 0.0 and cep_z >= 2.8 and (abs(t_cand - cep_period) / cep_period <= 0.14)
        # Allow slightly lower discrete-grid p0 / lifted-comb ratio when strongly corroborated by Power Cepstrum
        min_p0_frac = 0.12 if (cep_match and cep_z >= 4.0) else 0.25
        min_med_mult = 1.4 if (cep_match and cep_z >= 4.0) else 2.0
        if p0 < max(min_p0_frac * p_max, min_med_mult * p_med):
            continue

        max_m = min(6, int(math.floor(f_max / max(snapped_f0, 1e-6))))
        if max_m < 2:
            continue

        harm_energies: List[float] = []
        strong_count = 0
        for m in range(1, max_m + 1):
            _, pm = _local_peak(snapped_f0 * m)
            harm_energies.append(pm / p_max)
            if pm >= strong_thresh:
                strong_count += 1

        coverage = strong_count / float(max_m)
        if strong_count < 2 or (coverage < 0.45 and not (cep_match and cep_z >= 5.0)):
            continue

        # Penalize candidates whose implied period misses even/odd harmonics (e.g., f0/2)
        odd_hits = sum(1 for m_idx in range(0, max_m, 2) if harm_energies[m_idx] * p_max >= strong_thresh)
        odd_needed = (max_m + 1) // 2
        if not (cep_match and cep_z >= 5.0) and odd_hits < max(2, odd_needed - 1):
            continue

        mean_norm = float(np.mean(harm_energies))
        cep_bonus = (1.15 if cep_z >= 5.0 else 0.60) if cep_match else 0.0

        # Strong preference for lowest genuine fundamental explaining the full harmonic comb
        score = 1.35 * coverage + 0.65 * mean_norm + cep_bonus - 0.18 * math.log1p(snapped_f0 / f_min_valid)
        if score > best_score:
            best_score = score
            best_f0 = snapped_f0

    harmonics = [round(best_f0 * m, 4) for m in range(1, 6) if best_f0 * m <= f_max * 1.001]
    return round(best_f0, 4), harmonics


def compute_autocorrelation(x: np.ndarray, fs: float, max_lag_sec: Optional[float] = None) -> dict:
    """Compute normalized autocorrelation and detect strongest secondary periodicity peak."""
    arr = detrend_signal(x, "mean")
    n = arr.size
    if n < 8 or float(np.std(arr)) < 1e-12:
        return {"lags": [], "values": [], "peak_lag": 0.0, "peak_val": 0.0}

    n_fft = 1 << int(math.ceil(math.log2(max(2 * n, 16))))
    spec = np.fft.rfft(arr, n=n_fft)
    acf_full = np.fft.irfft(spec * np.conj(spec), n=n_fft)[:n]
    denom = float(acf_full[0])
    if denom <= 1e-15:
        return {"lags": [], "values": [], "peak_lag": 0.0, "peak_val": 0.0}
    acf = np.clip(acf_full / denom, -1.0, 1.0)

    if max_lag_sec is None:
        window_sec = n / max(fs, 1e-6)
        eff_max_lag = min(60.0, max(35.0, window_sec * 0.58))
    else:
        eff_max_lag = float(max_lag_sec)

    max_idx = min(n - 1, max(4, int(round(eff_max_lag * fs))))
    acf_sub = acf[: max_idx + 1]
    lags = np.arange(max_idx + 1, dtype=np.float64) / fs

    # Skip zero-lag mainlobe: start searching after first drop below 0.20 or 0.35s
    min_lag_idx = max(2, int(round(0.35 * fs)))
    zero_cross = np.where(acf_sub[1:] <= 0.2)[0]
    if zero_cross.size > 0:
        min_lag_idx = max(min_lag_idx, int(zero_cross[0]) + 1)

    peak_lag = 0.0
    peak_val = 0.0
    peak_idx = 0
    if min_lag_idx < acf_sub.size - 1:
        seg = acf_sub[min_lag_idx:]
        rel_idx = int(np.argmax(seg))
        peak_idx = min_lag_idx + rel_idx
        peak_val = float(max(0.0, seg[rel_idx]))
        peak_lag = float(lags[peak_idx])

    # Downsample long display arrays gently while preserving the exact peak sample
    if lags.size > 320:
        step = max(1, int(math.ceil(lags.size / 300.0)))
        keep = np.unique(np.concatenate([np.arange(0, lags.size, step), np.array([peak_idx, lags.size - 1])]))
        lags_out = lags[keep]
        vals_out = acf_sub[keep]
    else:
        lags_out = lags
        vals_out = acf_sub

    return {
        "lags": np.round(lags_out, 3).tolist(),
        "values": np.round(vals_out, 4).tolist(),
        "peak_lag": round(peak_lag, 3),
        "peak_val": round(peak_val, 4),
    }


def _find_top_peaks(freqs: np.ndarray, values: np.ndarray, is_db: bool, top_k: int = 5) -> List[dict]:
    """Identify top local spectral maxima excluding DC."""
    if freqs.size < 4:
        return []
    candidates: List[Tuple[float, float]] = []
    for i in range(1, freqs.size - 1):
        if values[i] >= values[i - 1] and values[i] >= values[i + 1]:
            if values[i] > values[i - 1] or values[i] > values[i + 1]:
                candidates.append((float(freqs[i]), float(values[i])))
    if not candidates:
        i_max = int(np.argmax(values[1:])) + 1
        candidates.append((float(freqs[i_max]), float(values[i_max])))

    candidates.sort(key=lambda item: item[1], reverse=True)
    # Enforce minimum spacing so broad sidelobes don't fill top-k
    selected: List[dict] = []
    min_sep = max(0.06, float(freqs[-1]) * 0.025)
    for freq, val in candidates:
        if any(abs(freq - s["freq"]) < min_sep for s in selected):
            continue
        selected.append(
            {
                "freq": round(freq, 4),
                "period_sec": round(1.0 / max(freq, 1e-6), 2),
                "value": round(val, 4 if not is_db else 2),
            }
        )
        if len(selected) >= top_k:
            break
    return selected


def analyze_signal(
    raw_signal: np.ndarray,
    fs: float,
    event_times: Optional[np.ndarray] = None,
    event_values: Optional[np.ndarray] = None,
    config: Optional[DSPConfig] = None,
    include_stft: bool = True,
) -> dict:
    """Run full DSP analysis pipeline on a uniformly sampled signal and optional raw events."""
    cfg = (config or DSPConfig(fs=fs)).normalized()
    raw = np.asarray(raw_signal, dtype=np.float64)
    n = raw.size
    window_sec = n / max(fs, 1e-6)
    times_rel = np.linspace(-window_sec + (1.0 / max(fs, 1e-6)), 0.0, n)

    filtered = apply_butterworth(
        raw,
        fs=fs,
        filter_type=cfg.filter_type,
        low_cut=cfg.low_cut,
        high_cut=cfg.high_cut,
        order=cfg.filter_order,
    )

    # Auto-scale Welch segment length in long Macro windows when using default nperseg
    eff_nperseg = cfg.nperseg
    eff_noverlap = cfg.noverlap
    if window_sec >= 180.0 and cfg.nperseg == DEFAULT_NPERSEG:
        target = 1024 if window_sec >= 240.0 else 512
        eff_nperseg = min(max(32, n // 2), target)
        eff_noverlap = int(eff_nperseg * 0.75)

    welch_f, welch_psd, welch_db = compute_welch_psd(
        filtered, fs=fs, nperseg=eff_nperseg, noverlap=eff_noverlap, window=cfg.window_fn, detrend=cfg.detrend
    )
    fft_f, fft_psd, fft_db = compute_raw_fft(filtered, fs=fs, window=cfg.window_fn, detrend=cfg.detrend)

    # Power Cepstrum computed first so Lomb-Scargle grid avoids scalloping loss at f0
    cepstrum = compute_power_cepstrum(filtered, fs=fs, window=cfg.window_fn, detrend=cfg.detrend)

    # Lower Lomb-Scargle floor dynamically so T=30s (0.033 Hz) slow beacons stay visible
    ls_f_min = 0.015 if window_sec >= 180.0 else max(0.025, 1.5 / max(window_sec, 10.0))
    ls_f_max = max(fs / 2.0, 0.5)
    ls_n_freqs = 260 if window_sec >= 180.0 else 200
    ls_freqs = np.linspace(ls_f_min, ls_f_max, ls_n_freqs)
    if cepstrum["peak_z"] >= 4.0 and ls_f_min <= cepstrum["peak_freq_hz"] <= ls_f_max:
        cep_f = float(cepstrum["peak_freq_hz"])
        ls_freqs = np.unique(np.concatenate([ls_freqs, np.array([cep_f])]))
    if event_times is not None and event_times.size >= 3:
        ls_vals = event_values if (event_values is not None and event_values.size == event_times.size) else np.ones_like(event_times)
        lomb_f, lomb_pow = compute_lomb_scargle(event_times, ls_vals, freqs=ls_freqs)
    else:
        lomb_f, lomb_pow = ls_freqs, np.zeros_like(ls_freqs)

    # Harmonic-Comb + Cepstrum fundamental recovery
    welch_f0, welch_harm = select_fundamental_frequency(welch_f, welch_psd, window_sec=window_sec, cepstrum=cepstrum)
    fft_f0, fft_harm = select_fundamental_frequency(fft_f, fft_psd, window_sec=window_sec, cepstrum=cepstrum)
    lomb_f0, lomb_harm = select_fundamental_frequency(lomb_f, lomb_pow, window_sec=window_sec, cepstrum=cepstrum)

    # Select active spectrum for summary stats
    if cfg.spectrum_method == "fft":
        act_f, act_linear, act_disp, is_db = fft_f, fft_psd, fft_db, True
    elif cfg.spectrum_method == "lomb_scargle":
        act_f, act_linear, act_disp, is_db = lomb_f, lomb_pow, lomb_pow, False
    else:
        act_f, act_linear, act_disp, is_db = welch_f, welch_psd, welch_db, True

    entropy = compute_spectral_entropy(welch_psd)
    lomb_entropy = compute_spectral_entropy(np.concatenate([[0.0], lomb_pow])) if lomb_pow.size else 1.0
    acf = compute_autocorrelation(filtered, fs=fs)

    # Dominant frequency & SNR/PMR from Welch PSD (robust against single-bin spikes)
    if welch_psd.size > 2:
        non_dc = welch_psd[1:]
        peak_idx = int(np.argmax(non_dc)) + 1
        median_floor = max(float(np.median(non_dc)), 1e-12)
        pmr_db = float(10.0 * math.log10(max(float(welch_psd[peak_idx]), 1e-12) / median_floor))
        noise_floor_db = float(10.0 * math.log10(median_floor))
    else:
        pmr_db, noise_floor_db = 0.0, -90.0

    lomb_peak = float(np.max(lomb_pow)) if lomb_pow.size else 0.0
    lomb_median = max(float(np.median(lomb_pow)), 1e-6) if lomb_pow.size else 1e-6
    lomb_pmr = lomb_peak / lomb_median

    if cfg.spectrum_method == "lomb_scargle" and lomb_peak > 0.0:
        dominant_freq = lomb_f0
        active_harmonics = lomb_harm
    elif cfg.spectrum_method == "fft" and fft_psd.size > 2:
        dominant_freq = fft_f0
        active_harmonics = fft_harm
    else:
        dominant_freq = welch_f0
        active_harmonics = welch_harm

    peaks = _find_top_peaks(act_f, act_disp, is_db=is_db, top_k=5)
    stft = (
        compute_stft(filtered, fs=fs, nperseg=cfg.stft_nperseg, noverlap=cfg.stft_noverlap, window=cfg.window_fn, detrend=cfg.detrend)
        if include_stft
        else None
    )

    return {
        "times": np.round(times_rel, 2).tolist(),
        "raw": np.round(raw, 4).tolist(),
        "filtered": np.round(filtered, 4).tolist(),
        "welch": {
            "freqs": np.round(welch_f, 4).tolist(),
            "psd": welch_psd.tolist(),
            "power_db": np.round(welch_db, 2).tolist(),
            "fundamental_freq": welch_f0,
            "harmonics": welch_harm,
        },
        "fft": {
            "freqs": np.round(fft_f, 4).tolist(),
            "psd": fft_psd.tolist(),
            "power_db": np.round(fft_db, 2).tolist(),
            "fundamental_freq": fft_f0,
            "harmonics": fft_harm,
        },
        "lomb_scargle": {
            "freqs": np.round(lomb_f, 4).tolist(),
            "power": np.round(lomb_pow, 4).tolist(),
            "peak_power": round(lomb_peak, 4),
            "dominant_freq": lomb_f0,
            "fundamental_freq": lomb_f0,
            "harmonics": lomb_harm,
            "pmr": round(lomb_pmr, 2),
        },
        "cepstrum": cepstrum,
        "harmonics": active_harmonics,
        "stft": stft,
        "autocorr": acf,
        "spectral_entropy": round(entropy, 4),
        "lomb_entropy": round(lomb_entropy, 4),
        "dominant_freq": round(dominant_freq, 4),
        "dominant_period_sec": round(1.0 / max(dominant_freq, 1e-6), 2),
        "noise_floor_db": round(noise_floor_db, 2),
        "pmr_db": round(pmr_db, 2),
        "peaks": peaks,
        "active_method": cfg.spectrum_method,
        "fs": fs,
        "window_sec": round(window_sec, 1),
    }
