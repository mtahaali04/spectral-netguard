# Spectral NetGuard

**Spectral NetGuard** is a dual-discipline **Computer Communication & Networks (CCN)** and **Digital Signal Processing (DSP)** real-time anomaly detection platform. It converts packet-arrival streams into uniform and irregular time-series telemetry to expose jittered Command-and-Control (C2) beacons, volumetric TCP SYN floods, and coordinated multi-host traffic clusters.

![Spectral NetGuard Walkthrough](docs/media/walkthrough.gif)

## Screenshots

### Dark Theme (Navy · Cyan · Multi-Stop STFT Waterfall)
![Spectral NetGuard Dark Theme Dashboard](docs/media/dashboard-dark.png)

### Light Theme (White · Pine-Teal · Colorblind-Safe YlGnBu Waterfall)
![Spectral NetGuard Light Theme Dashboard](docs/media/dashboard-light.png)

| C2 Beacon Inspection (`P-Score Factors` + Autocorrelation) | Butterworth DSP Filter Lab (`Bandpass O4`) |
| --- | --- |
| ![C2 Beacon Inspection](docs/media/c2-inspection.png) | ![Butterworth DSP Filter Lab](docs/media/dsp-filter-lab.png) |
| **PCAP Replay Scrubber (`sample_mixed_capture.pcap`)** | **LIVE Mode Safety Latch (Armed Containment)** |
| ![PCAP Replay Scrubber](docs/media/pcap-replay.png) | ![LIVE Mode Safety Latch](docs/media/live-safety-latch.png) |

## Key Capabilities

- **Multi-Source Capture (`core/capture.py`)**
  - **Built-in Simulator** (zero root required): Poisson HTTPS/DNS/HTTP3 baseline, 20%–40% jittered C2 beacons with mid-run frequency shift (`2.0s ↔ 5.0s`), and controlled TCP SYN flood bursts.
  - **PCAP / PCAPNG Replay**: Native binary libpcap (microsecond & nanosecond, LE/BE) and PCAPNG (SHB/IDB/EPB) parser with Ethernet/VLAN/Raw IP/Linux SLL decoding, scrubber timeline, speed controls (`0.5×–5×`), and built-in sample capture. Uses Scapy as fallback for exotic link types when installed.
  - **Live NIC Capture**: Optional Scapy `AsyncSniffer` with clear availability diagnostics.
- **5-Tuple Flow Tracking (`core/flow_tracker.py`)**
  - Thread-safe ring buffers keyed by `(src_ip, dst_ip, dst_port, protocol)` with ephemeral source-port tracking, TCP flag ratio accounting (`SYN`, `SYN-ACK`, `ACK`, `RST`, `FIN`, `PSH`), and inter-arrival time (`IAT`) mean/std/CV.
- **DSP Analysis Engine (`core/dsp_engine.py`)**
  - Detrending (`none`, `mean`, `linear`) and windowing (`hann`, `hamming`, `blackman`, `flattop`, `rect`).
  - Zero-phase forward-backward Butterworth SOS filtering (`lowpass`, `highpass`, `bandpass`, `bandstop`, orders 1–6).
  - Welch averaged PSD, one-sided Raw FFT, and normalized Lomb-Scargle periodogram (with automatic point-process Bartlett fallback for constant-size beacon packets).
  - Short-Time Fourier Transform (STFT) waterfall matrix, Shannon spectral entropy, and secondary autocorrelation peak detection.
  - Uses SciPy / scikit-learn when installed, with exact pure-NumPy analytical fallbacks.
- **Scoring & Clustering (`core/scorer.py`)**
  - Multi-factor **P-Score (0–100)** combining IAT regularity, Rayleigh Z / spectral prominence, jitter-smoothed arrival envelope entropy, and smoothed autocorrelation peak.
  - **SYN Flood Classifier** tracking active `SYN/s` and `SYN / max(SYN-ACK, 1)` ratios.
  - **DBSCAN Flow Clustering** grouping correlated beacon hosts across calibrated spectral/behavioral features.
- **Safe Active Containment (`core/containment.py`)**
  - Linux `iptables` block/unblock engine with automatic **dry-run fallback** on Windows or non-root systems.
  - Strict whitelist rejecting loopback, link-local, multicast, unspecified, and discovered local host IPs (`HTTP 403`).
  - Blocked IPs are immediately dropped from live simulation and PCAP pipelines with full audit logging.
- **Precision Instrument UI (`templates/index.html`, `static/`)**
  - Dual hybrid themes with WCAG AA contrast: **Dark** (deep navy-slate matte surfaces, blue-gray hairlines, cyan/ice-blue traces, and multi-stop slate-teal → cyan → yellow → amber STFT waterfall) and **Light** (clean white surfaces, deep pine-teal chrome/traces, and colorblind-safe `YlGnBu` STFT waterfall).
  - Compact workbench controls: keyboard-accessible segmented pills with sliding active indicators (`SIM / PCAP / LIVE`, `Welch PSD / Raw FFT / Lomb-Scargle`, replay speed `0.5×–5×`), status-dot dropdowns (`Scenario`, `Butterworth Response`), and stacked inline `Severity Mix` & `Band Occupancy` meters.
  - Precision interaction polish: rolling `tabular-nums` KPI counters coalesced via `requestAnimationFrame`, single-pass border sweep strictly on new `CRITICAL` alerts, PCAP timeline scrubber with STFT anomaly ticks, `LIVE LOCKED` diagnostic banner, and **Slide-to-Confirm Safety Latch** (pointer drag + keyboard arm→confirm) for `LIVE` containment vs fast `SIMULATION` blocking.
  - High-DPI Canvas 2D charts with live theme switching and `ResizeObserver` layouts: Time-Domain Waveform (Raw vs Filtered + zoom/crosshair), Frequency Spectrum (clickable peaks matching Flow Matrix), STFT Waterfall Spectrogram (256-entry LUT + dB colorbar), and Autocorrelation Lag plot.
  - Calm flow-table actions: neutral gray-outlined `Block` buttons at rest on `Normal` rows, revealing crimson tint on hover/focus and on flagged `SYN Flood` / `C2 Beacon` / `Suspect` rows.
  - Zero external CDN dependencies; native Engine.IO v4 / Socket.IO v4 WebSocket client with HTTP polling fallback.

## Quick Start

```bash
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. The simulator starts automatically in the `combined` scenario (normal Poisson HTTPS/DNS traffic + correlated jittered C2 beacons + SYN flood burst) with 36 seconds of pre-warmed history.

> **Note:** On environments without `scipy`, `scikit-learn`, or `scapy`, all DSP, DBSCAN clustering, PCAP/PCAPNG replay, and simulation features still run cleanly using built-in NumPy/stdlib implementations.

## DSP Ablation & Empirical Benchmarks

Reproducible deterministic experiments (`benchmarks/dsp_ablation.py`, fixed `seed=42`, `20` trials/cell) run directly against Spectral NetGuard's `core/` modules (`requirements-bench.txt` adds plotting-only `matplotlib`/`Pillow` without bloating `requirements.txt`). Raw outputs are written to `benchmarks/results/dsp_ablation.csv` and `benchmarks/results/dsp_ablation.json`.

### 1. Jitter Sweep & Spectral Estimator Comparison (`window=180s`, `fs=10 Hz`, `nperseg=512`)
![DSP Jitter Sweep and Estimator Ablation](docs/media/bench-jitter-ablation.png)

| Period (`f_true`) | Jitter | Welch Recall (`P≥68`) | FFT Recall (`P≥68`) | LS Recall (`P≥68`) | Welch Mean `P` (Sep `Δ`) | Welch Median Freq Err |
| --- | --- | --- | --- | --- | --- | --- |
| `5s` (`0.20 Hz`) | `0%` | `100.0%` | `100.0%` | `100.0%` | `100.0` (`+98.0`) | `1999.6%`* |
| `5s` (`0.20 Hz`) | `10%` | `100.0%` | `100.0%` | `100.0%` | `88.4` (`+86.2`) | `2.4%` |
| `5s` (`0.20 Hz`) | `15%` | `85.0%` | `100.0%` | `95.0%` | `79.1` (`+77.0`) | `2.4%` |
| `5s` (`0.20 Hz`) | `20%` | `30.0%` | `80.0%` | `35.0%` | `65.0` (`+62.8`) | `2.4%` |
| `5s` (`0.20 Hz`) | `30%` | `0.0%` | `0.0%` | `0.0%` | `47.5` (`+45.4`) | `4.9%` |
| `5s` (`0.20 Hz`) | `50%` | `0.0%` | `0.0%` | `0.0%` | `36.7` (`+34.7`) | `876.6%` |
| `10s` (`0.10 Hz`) | `0%` | `100.0%` | `100.0%` | `100.0%` | `100.0` (`+98.0`) | `2400.0%`* |
| `10s` (`0.10 Hz`) | `10%` | `85.0%` | `95.0%` | `85.0%` | `78.0` (`+75.9`) | `2.3%` |
| `10s` (`0.10 Hz`) | `20%` | `0.0%` | `5.0%` | `0.0%` | `49.3` (`+47.3`) | `2.3%` |
| `30s` (`0.033 Hz`) | `0%` | `0.0%` | `100.0%` | `0.0%` | `43.6` (`+41.7`) | `7400.0%`† |
| `30s` (`0.033 Hz`) | `20%` | `0.0%` | `0.0%` | `0.0%` | `40.0` (`+38.0`) | `17.3%`† |

**Background / Normal Flow False-Positive Rate (`n=8,640` Poisson + log-normal bursty flow evaluations per estimator):**

| Estimator | Mean `P-Score` | p95 `P-Score` | Max `P-Score` | FPR @ Warning (`P≥50`) | FPR @ Critical (`P≥68`) |
| --- | --- | --- | --- | --- | --- |
| Raw FFT | `12.53` | `15.60` | `27.70` | `0.00%` | `0.00%` |
| Welch PSD | `2.05` | `6.90` | `25.00` | `0.00%` | `0.00%` |
| Lomb-Scargle | `10.19` | `14.00` | `25.00` | `0.00%` | `0.00%` |

### 2. Butterworth Bandpass Filter Ablation (`T=2.0s`, `20%` jitter, `0.08–1.50 Hz O4`)
![Butterworth Bandpass Filter Ablation](docs/media/bench-filter-ablation.png)

| Scenario (`T=2.0s`) | Peak vs. Full-Spec Median (OFF → ON) | Freq Recovery ±15% (OFF → ON) | Signal-Path `P` (OFF → ON) | Multiplexed `P` (OFF → ON) |
| --- | --- | --- | --- | --- |
| `clean_control` | `7.5 → 57.4 dB` (`+49.9 dB`) | `100.0% → 100.0%` | `47.8 → 87.4` | `85.9 → 97.6` |
| `low_freq_drift` | `7.8 → 57.6 dB` (`+49.8 dB`) | `0.0% → 100.0%` | `80.9 → 88.6` | `100.0 → 98.6` |
| `high_freq_bursts` | `-3.0 → 47.2 dB` (`+50.2 dB`) | `0.0% → 40.0%` | `88.5 → 76.3`‡ | `46.5 → 43.7` |
| `combined_drift_and_bursts` | `-3.4 → 46.7 dB` (`+50.1 dB`) | `0.0% → 25.0%` | `80.6 → 75.4`‡ | `43.1 → 44.2` |

### Honest Engineering Takeaways
- **\*0%-jitter Dirac-comb harmonics:** An exact constant-interval impulse train produces equal-height spectral harmonics at $k/T$ all the way to Nyquist (`5.0 Hz`), so naive `argmax` often locks onto a high-order harmonic (`2–5 Hz`) instead of the fundamental `f_true`. Small jitter (`5–20%`) actually damps high harmonics and drops Welch median frequency error to `2.3–2.4%`.
- **†Slow-beacon (`T=30s`) coverage gap:** `0.0333 Hz` falls below Lomb-Scargle's lower bound (`0.05 Hz` in `core/dsp_engine.py`) and Rayleigh Z's lower bound (`0.08 Hz` in `core/scorer.py`), and exceeds the `12.0s` autocorrelation lag cap—explaining the `0.0%` Welch/LS critical recall.
- **‡Out-of-band rejection vs. in-band SNR & burst inflation:** `beacon_band_snr_db` compares beacon-band peak power (`f_true ± 0.08 Hz`) against the **full-spectrum (`0–5 Hz`) non-DC Welch median**. Because the `0.08–1.50 Hz` passband occupies ~28% of bins and ~72% sit in the attenuated stopband, the `~+49.8` to `+50.2 dB` jump (including `+49.9 dB` on `clean_control`) measures **out-of-band stopband rejection**, not pure in-band SNR gain. Without filtering, strong `3.1 / 4.2 Hz` tones inflate `PMR` and depress `spectral_entropy`, producing a *higher* raw `Signal-Path P` (`88.5`) on the wrong frequency (`0%` recovery); zero-phase Butterworth bandpass filtering strips those stopband bursts and restores `100%` of `low_freq_drift` frequencies.
- **Jitter vs. `P≥68` recall cliff:** On `5s`/`10s` beacons over a `180s` window, Welch maintains `85–100%` critical recall up to `10–15%` jitter, drops sharply above `20%`, and still separates cleanly from Poisson/bursty background traffic (`+34.7` to `+45.4` `Δ P` at `30–50%` jitter, `0.00%` FPR across `8,640` synthetic normal flows). Note that real-world benign periodic traffic (NTP, OS telemetry, DNS keepalives) is **not** modeled in this synthetic baseline—real-PCAP validation is required before quoting production FPR.

### 3. Real-World PCAP Evaluation (*Pending Real Captures*)
No real-world `.pcap`/`.pcapng` files are checked into `benchmarks/pcaps/` yet, so **no real-world Precision/Recall/F1 claims are reported here**. The evaluation harness (`benchmarks/eval_pcap.py`) has been verified with `--self-test` (`SYNTHETIC_SANITY_CHECK` only) and supports both Malware-Traffic-Analysis JSON manifests and Stratosphere CTU-13 `.binetflow` CSV labels:

```bash
# Optional plotting/analysis dependencies (keeps runtime requirements.txt slim)
python -m pip install -r requirements-bench.txt

# Re-run deterministic DSP ablation
python benchmarks/dsp_ablation.py

# Validate harness with temporary synthetic fixture (no real PCAP needed)
python benchmarks/eval_pcap.py --self-test

# Run on a real capture (drop files in gitignored benchmarks/pcaps/)
python benchmarks/eval_pcap.py --pcap benchmarks/pcaps/<file>.pcap --labels benchmarks/pcaps/<labels>.json --out benchmarks/results/
python benchmarks/eval_pcap.py --pcap benchmarks/pcaps/<file>.pcap --labels benchmarks/pcaps/<file>.binetflow --label-format binetflow --out benchmarks/results/
```

## Architecture

```text
spectral-netguard/
├── app.py                        # Flask + SocketIO server, REST APIs, telemetry broadcaster
├── config.py                     # Sampling rates, thresholds, whitelist & server defaults
├── core/
│   ├── capture.py                # PCAP/PCAPNG parser, replay controller, Scapy live sniffer
│   ├── flow_tracker.py           # 5-tuple flow engine, TCP flag ratios, IAT ring buffers
│   ├── dsp_engine.py             # Detrend, window, Butterworth SOS, Welch, FFT, Lomb-Scargle, STFT
│   ├── scorer.py                 # P-Score (Rayleigh Z + envelope), SYN flood, DBSCAN clustering
│   └── containment.py            # iptables engine with strict whitelist & dry-run fallback
├── simulator/
│   ├── engine.py                 # Threaded scenario orchestrator
│   ├── normal_traffic.py         # Poisson HTTPS/DNS/HTTP3 traffic
│   ├── c2_beacon_sim.py          # Jittered C2 beacon with 2s <-> 5s frequency shift
│   └── syn_flood_sim.py          # Volumetric TCP SYN flood burst generator
├── tests/
│   ├── test_dsp_engine.py        # Synthetic signal verification for all DSP primitives
│   ├── test_flow_and_scorer.py   # Flow tracking, SYN flood, jittered C2 vs Poisson, DBSCAN
│   ├── test_api.py               # REST, PCAP upload/demo, containment, SocketIO tests
│   └── test_benchmarks.py        # Evaluation harness labelers, metrics & self-test
├── benchmarks/
│   ├── dsp_ablation.py           # Deterministic jitter, estimator & Butterworth ablation
│   ├── eval_pcap.py              # Real-world PCAP evaluation CLI (JSON / CTU-13 binetflow)
│   ├── pcaps/README.md           # Drop directory layout (captures/zips/bins gitignored)
│   └── results/                  # Ablation CSV/JSON and evaluation artifacts
├── requirements-bench.txt        # Optional plotting dependencies (matplotlib, Pillow)
├── templates/index.html          # Edge-to-edge telemetry workbench
├── docs/media/                   # README screenshots and animated walkthrough GIF
└── static/
    ├── css/tokens.css            # Dark (Navy/Cyan) & Light (White/Pine-Teal) design tokens
    ├── css/style.css             # Precision instrument layout & responsive rules
    └── js/
        ├── charts.js             # High-DPI Canvas 2D Waveform, Spectrum, STFT, ACF charts
        ├── lab.js                # DSP Filter Lab & PCAP replay scrubber controller
        └── app.js                # State store, WebSocket client, bidirectional cross-panel sync
```

## REST API Overview

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/status` | Server mode, simulator, PCAP, live NIC, DSP, containment state |
| `GET` | `/api/telemetry` | Full snapshot frame (optional `?flow_id=...` or `__global__`) |
| `POST` | `/api/mode` | Switch mode: `{"mode": "sim" \| "pcap" \| "live"}` |
| `POST` | `/api/sim/start` | Start scenario (`baseline`, `c2_beacon`, `syn_flood`, `combined`) |
| `POST` | `/api/sim/stop` | Stop simulator thread |
| `POST` | `/api/sim/shift` | Toggle or set C2 beacon interval (`2.0s ↔ 5.0s`) |
| `POST` | `/api/dsp/config` | Update estimator, window, detrend, Butterworth filter, `fs`, `window_sec` |
| `POST` | `/api/pcap/demo` | Load built-in 60s mixed `.pcap` capture |
| `POST` | `/api/pcap/upload` | Upload multipart `.pcap` / `.pcapng` capture |
| `POST` | `/api/pcap/control` | Replay control: `play`, `pause`, `seek`, `speed` (`0.5/1/2/5`) |
| `GET` | `/api/flows` | Scored active 5-tuple flows and DBSCAN clusters |
| `GET` | `/api/flows/<id>/analysis` | Single-flow DSP & P-Score factor breakdown |
| `GET` | `/api/containment` | Blocked IPs, whitelist CIDRs, dry-run flag, audit log |
| `POST` | `/api/containment/block` | Block IP (enforces whitelist; `403` for protected IPs) |
| `POST` | `/api/containment/unblock` | Remove IP block rule |
| `POST` | `/api/containment/settings` | Toggle `auto_contain` policy |

## Verification

```bash
python -m py_compile app.py config.py core/*.py simulator/*.py tests/*.py
node --check static/js/charts.js static/js/lab.js static/js/app.js
pytest -v
```
