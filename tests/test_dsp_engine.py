"""Synthetic signal verification tests for core/dsp_engine.py."""

from __future__ import annotations

import numpy as np

from core.dsp_engine import (
    DSPConfig,
    analyze_signal,
    apply_butterworth,
    compute_autocorrelation,
    compute_lomb_scargle,
    compute_raw_fft,
    compute_spectral_entropy,
    compute_stft,
    compute_welch_psd,
    detrend_signal,
)


def _tone_power_db(x: np.ndarray, fs: float, target_freq: float) -> float:
    freqs, psd, _ = compute_raw_fft(x, fs, window="hann", detrend="mean")
    idx = int(np.argmin(np.abs(freqs - target_freq)))
    return float(10.0 * np.log10(max(float(psd[idx]), 1e-15)))


def test_detrend_removes_dc_and_linear_ramp():
    t = np.linspace(0.0, 20.0, 200)
    ramp = 5.0 + 1.8 * t + np.sin(2.0 * np.pi * 0.5 * t)
    d_mean = detrend_signal(ramp, "mean")
    assert abs(float(np.mean(d_mean))) < 1e-9

    d_lin = detrend_signal(ramp, "linear")
    slope = np.polyfit(t, d_lin, 1)[0]
    assert abs(float(np.mean(d_lin))) < 1e-9
    assert abs(float(slope)) < 1e-6


def test_welch_and_fft_recover_synthetic_tones():
    fs = 10.0
    t = np.arange(0, 60.0, 1.0 / fs)
    sig = np.sin(2.0 * np.pi * 0.5 * t) + 0.8 * np.sin(2.0 * np.pi * 1.5 * t)

    w_f, w_psd, _ = compute_welch_psd(sig, fs=fs, nperseg=256, noverlap=192, window="hann", detrend="linear")
    f_f, f_psd, _ = compute_raw_fft(sig, fs=fs, window="hann", detrend="linear")

    w_dom = float(w_f[int(np.argmax(w_psd[1:])) + 1])
    f_dom = float(f_f[int(np.argmax(f_psd[1:])) + 1])
    assert abs(w_dom - 0.5) <= 0.05
    assert abs(f_dom - 0.5) <= 0.05

    # Verify secondary tone at 1.5 Hz also resolves cleanly
    mask = (w_f >= 1.2) & (w_f <= 1.8)
    w_sec = float(w_f[mask][int(np.argmax(w_psd[mask]))])
    assert abs(w_sec - 1.5) <= 0.05


def test_lomb_scargle_irregular_and_constant_amplitude():
    rng = np.random.default_rng(7)
    # 1. Irregularly sampled sinusoid at 0.5 Hz
    t_irr = np.sort(rng.uniform(0.0, 40.0, 140))
    y_irr = np.sin(2.0 * np.pi * 0.5 * t_irr)
    freqs, power = compute_lomb_scargle(t_irr, y_irr, f_min=0.1, f_max=2.0, n_freqs=200)
    peak_f = float(freqs[int(np.argmax(power))])
    assert abs(peak_f - 0.5) <= 0.05
    assert float(np.max(power)) > 0.7

    # 2. Constant-amplitude jittered pulse train (2.0s period = 0.5 Hz)
    t_pulses = []
    cur = 0.0
    for _ in range(30):
        t_pulses.append(cur)
        cur += 2.0 + float(rng.uniform(-0.35, 0.35))
    t_arr = np.asarray(t_pulses)
    y_const = np.ones_like(t_arr) * 148.0
    f2, p2 = compute_lomb_scargle(t_arr, y_const, f_min=0.1, f_max=2.0, n_freqs=200)
    peak_f2 = float(f2[int(np.argmax(p2))])
    assert abs(peak_f2 - 0.5) <= 0.06
    assert float(np.max(p2)) > 0.4


def test_butterworth_filters_attenuation_and_zero_phase():
    fs = 10.0
    t = np.arange(0, 60.0, 1.0 / fs)
    low_tone = np.sin(2.0 * np.pi * 0.5 * t)
    high_tone = np.sin(2.0 * np.pi * 2.2 * t)
    mid_tone = np.sin(2.0 * np.pi * 0.7 * t)
    combined = low_tone + high_tone

    # Lowpass at 0.9 Hz: keeps 0.5 Hz, suppresses 2.2 Hz by > 18 dB
    lp = apply_butterworth(combined, fs=fs, filter_type="lowpass", high_cut=0.9, order=4)
    assert _tone_power_db(lp, fs, 0.5) - _tone_power_db(combined, fs, 0.5) > -3.0
    assert _tone_power_db(combined, fs, 2.2) - _tone_power_db(lp, fs, 2.2) > 18.0

    # Zero-phase check: filtered lowpass correlates strongly with zero-shifted 0.5 Hz sine
    corr = float(np.corrcoef(lp[50:-50], low_tone[50:-50])[0, 1])
    assert corr > 0.98

    # Highpass at 1.2 Hz: keeps 2.2 Hz, suppresses 0.5 Hz by > 18 dB
    hp = apply_butterworth(combined, fs=fs, filter_type="highpass", low_cut=1.2, order=4)
    assert _tone_power_db(hp, fs, 2.2) - _tone_power_db(combined, fs, 2.2) > -3.0
    assert _tone_power_db(combined, fs, 0.5) - _tone_power_db(hp, fs, 0.5) > 18.0

    # Bandpass 0.4 - 1.0 Hz on 0.15 + 0.7 + 2.2 Hz
    tri = np.sin(2.0 * np.pi * 0.15 * t) + mid_tone + high_tone
    bp = apply_butterworth(tri, fs=fs, filter_type="bandpass", low_cut=0.4, high_cut=1.0, order=4)
    assert _tone_power_db(bp, fs, 0.7) - _tone_power_db(tri, fs, 0.7) > -3.0
    assert _tone_power_db(tri, fs, 2.2) - _tone_power_db(bp, fs, 2.2) > 18.0

    # Bandstop 0.4 - 1.0 Hz suppresses 0.7 Hz by > 18 dB while keeping 2.2 Hz
    bs = apply_butterworth(tri, fs=fs, filter_type="bandstop", low_cut=0.4, high_cut=1.0, order=4)
    assert _tone_power_db(bs, fs, 2.2) - _tone_power_db(tri, fs, 2.2) > -3.0
    assert _tone_power_db(tri, fs, 0.7) - _tone_power_db(bs, fs, 0.7) > 18.0


def test_stft_tracks_frequency_shift():
    fs = 10.0
    t1 = np.arange(0, 30.0, 1.0 / fs)
    t2 = np.arange(30.0, 60.0, 1.0 / fs)
    sig = np.concatenate([np.sin(2.0 * np.pi * 0.5 * t1), np.sin(2.0 * np.pi * 1.4 * t2)])
    stft = compute_stft(sig, fs=fs, nperseg=64, noverlap=48, window="hann", detrend="mean")
    freqs = np.asarray(stft["freqs"])
    mat = np.asarray(stft["power_db"])

    # Early frames peak near 0.5 Hz; late frames peak near 1.4 Hz
    early_col = mat[:, 2]
    late_col = mat[:, -3]
    early_f = float(freqs[int(np.argmax(early_col[1:])) + 1])
    late_f = float(freqs[int(np.argmax(late_col[1:])) + 1])
    assert abs(early_f - 0.5) <= 0.2
    assert abs(late_f - 1.4) <= 0.2


def test_spectral_entropy_separates_tone_and_noise():
    fs = 10.0
    t = np.arange(0, 60.0, 1.0 / fs)
    tone = np.sin(2.0 * np.pi * 0.5 * t)
    rng = np.random.default_rng(123)
    noise = rng.standard_normal(t.size)

    _, tone_psd, _ = compute_welch_psd(tone, fs=fs, nperseg=128, noverlap=96)
    _, noise_psd, _ = compute_welch_psd(noise, fs=fs, nperseg=128, noverlap=96)

    assert compute_spectral_entropy(tone_psd) < 0.35
    assert compute_spectral_entropy(noise_psd) > 0.80


def test_autocorrelation_and_analyze_signal():
    fs = 10.0
    t = np.arange(0, 40.0, 1.0 / fs)
    sig = np.sin(2.0 * np.pi * 0.5 * t)
    acf = compute_autocorrelation(sig, fs=fs, max_lag_sec=8.0)
    assert abs(acf["peak_lag"] - 2.0) <= 0.2
    assert acf["peak_val"] > 0.8

    cfg = DSPConfig(fs=fs, window_sec=40.0, filter_type="none", spectrum_method="welch")
    res = analyze_signal(sig, fs=fs, config=cfg, include_stft=True)
    assert abs(res["dominant_freq"] - 0.5) <= 0.08
    assert res["stft"] is not None
    assert len(res["peaks"]) >= 1
    assert "cepstrum" in res
    assert "harmonics" in res


def test_cepstrum_and_harmonic_comb_recover_zero_jitter_fundamental():
    fs = 10.0
    window_sec = 180.0
    n = int(round(fs * window_sec))
    for period_sec in (2.0, 5.0):
        f_true = 1.0 / period_sec
        ev_t = np.arange(0.2, window_sec, period_sec)
        ev_v = np.full_like(ev_t, 150.0)
        sig = np.zeros(n, dtype=np.float64)
        idx = np.clip(np.round(ev_t * fs).astype(np.int64), 0, n - 1)
        np.add.at(sig, idx, 1.0)

        for method in ("welch", "fft", "lomb_scargle"):
            cfg = DSPConfig(fs=fs, window_sec=window_sec, nperseg=512, noverlap=384, spectrum_method=method)
            res = analyze_signal(sig, fs=fs, event_times=ev_t, event_values=ev_v, config=cfg, include_stft=False)
            assert abs(res["dominant_freq"] - f_true) / f_true <= 0.06, (
                f"method={method} T={period_sec}s got f0={res['dominant_freq']} expected {f_true}"
            )
            assert abs(res["cepstrum"]["peak_period_sec"] - period_sec) / period_sec <= 0.08
            assert len(res["harmonics"]) >= 3
            assert abs(res["harmonics"][0] - f_true) / f_true <= 0.06
