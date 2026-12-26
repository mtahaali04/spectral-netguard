# Spectral NetGuard

**Spectral NetGuard** is a dual-discipline **Computer Communication & Networks (CCN)** and **Digital Signal Processing (DSP)** real-time anomaly detection platform. It converts packet-arrival streams into uniform and irregular time-series telemetry to expose jittered Command-and-Control (C2) beacons, volumetric TCP SYN floods, and coordinated multi-host traffic clusters.

![Spectral NetGuard Walkthrough](docs/media/walkthrough.gif)

## Screenshots

### Dark Theme — Phosphor Lab (Graphite · Emerald `162°` · Violet `300°` · Vermilion `25°`)
![Spectral NetGuard Dark Theme Dashboard](docs/media/dashboard-dark.png)

### Light Theme — Vellum Lab (Archival Vellum · Emerald `162°` · Royal Violet `300°` · Vermilion `25°`)
![Spectral NetGuard Light Theme Dashboard](docs/media/dashboard-light.png)

| C2 Beacon Inspection (Harmonic Comb + `Cepstrum` Tab) | Butterworth DSP Filter Lab (Live Passband Preview + Crosshair) |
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
  - **Golden-Angle OKLCH 4-color system** (`61.8% / 23.6% / 14.6%`, WCAG 2.2 AA verified & sRGB in-gamut): **Phosphor Lab (Dark)** (optical-glass graphite `175°`, Phosphor Emerald `162°`, Spectral Violet `300°`, Signal Vermilion `25°`, obsidian→pine→emerald→violet STFT waterfall) and **Vellum Lab (Light)** (warm archival vellum `90°`, deep emerald `162°`, royal violet `300°`, vermilion `25°`, vellum→sage→emerald→violet STFT waterfall).
  - **Interactive RF overlays (zero card bloat):** harmonic comb overlay (`f0..5f0` + `T=1/f0` pill) on peak hover or flagged flow selection, inline **`ACF | Cepstrum`** view toggle in the dock, live client-side **Butterworth passband preview** (`|H(f)|²` contour + shaded stopbands before clicking `Apply DSP`), **synchronized magnetic crosshair** across Waveform and STFT Waterfall, and inline **`60s | 300s`** Micro/Macro window scale toggle.
  - Compact workbench controls: keyboard-accessible segmented pills with sliding active indicators (`SIM / PCAP / LIVE`, `Welch PSD / Raw FFT / Lomb-Scargle`, replay speed `0.5×–5×`), status-dot dropdowns (`Scenario`, `Butterworth Response`), honest `Stream` / `HTTP Poll` / `Paused` status badge, and stacked inline `Severity Mix` & `Band Occupancy` meters.
  - Precision interaction polish: rolling `tabular-nums` KPI counters coalesced via `requestAnimationFrame`, single-pass border sweep strictly on new `CRITICAL` alerts, PCAP timeline scrubber with STFT anomaly ticks, `LIVE LOCKED` diagnostic banner, and **Slide-to-Confirm Safety Latch** (pointer drag + keyboard arm→confirm) for `LIVE` containment vs fast `SIMULATION` blocking.
  - Calm flow-table actions: neutral-tinted `Normal` badges with a `162°` indicator dot, neutral-outlined `Block` buttons at rest on `Normal` rows (vermilion only on hover/focus and flagged threat rows).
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

### 1. Jitter Sweep, Cepstrum Fundamental Recovery & Dual-Scale Macro Mode (`5s/10s: 180s` · `30s: 300s Macro`)
![DSP Jitter Sweep and Estimator Ablation](docs/media/bench-jitter-ablation.png)

**Before vs. After Upgrading to Power Cepstrum + Harmonic-Comb `f0` + Dual-Scale `300s` Macro Window:**

| Period (`f_true`) | Case | Estimator | Median Freq Err (Before → After) | Recall @ Crit `P≥68` (Before → After) | Mean `P` (Before → After) |
| --- | --- | --- | --- | --- | --- |
| `5.0s` (`0.20 Hz`) | `0%` jitter | Raw FFT | `600.0% → 0.0%` | `100.0% → 100.0%` | `100.0 → 100.0` |
| `5.0s` (`0.20 Hz`) | `0%` jitter | Welch PSD | `1999.6% → 2.4%` | `100.0% → 100.0%` | `100.0 → 100.0` |
| `5.0s` (`0.20 Hz`) | `0%` jitter | Lomb-Scargle | `899.8% → 13.4%` | `100.0% → 100.0%` | `100.0 → 100.0` |
| `10.0s` (`0.10 Hz`) | `0%` jitter | Raw FFT | `900.0% → 0.0%` | `100.0% → 100.0%` | `100.0 → 100.0` |
| `10.0s` (`0.10 Hz`) | `0%` jitter | Welch PSD | `2400.0% → 2.3%` | `100.0% → 100.0%` | `100.0 → 100.0` |
| `10.0s` (`0.10 Hz`) | `0%` jitter | Lomb-Scargle | `3199.3% → 20.8%` | `100.0% → 100.0%` | `100.0 → 100.0` |
| `10.0s` (`0.10 Hz`) | `15%` jitter | Welch PSD | `2.3% → 2.3%` | `10.0% → 100.0%` | `61.3 → 86.0` |
| `10.0s` (`0.10 Hz`) | `20%` jitter | Welch PSD | `2.3% → 2.3%` | `0.0% → 80.0%` | `49.3 → 74.6` |
| `30.0s` (`0.033 Hz`) | `0%` jitter | Welch PSD | `7400.0% → 12.1%` | `0.0% → 100.0%` | `43.6 → 87.5` |
| `30.0s` (`0.033 Hz`) | `0%` jitter | Lomb-Scargle | `8470.5% → 522.5%`† | `0.0% → 100.0%` | `45.7 → 88.0` |
| `30.0s` (`0.033 Hz`) | `10%` jitter | Welch PSD | `17.3% → 14.7%` | `0.0% → 100.0%` | `40.1 → 84.5` |
| `30.0s` (`0.033 Hz`) | `15%` jitter | Welch PSD | `17.3% → 12.1%` | `0.0% → 95.0%` | `40.0 → 78.7` |
| `30.0s` (`0.033 Hz`) | `20%` jitter | Welch PSD | `17.3% → 2580.7%`† | `0.0% → 85.0%` | `40.0 → 72.4` |

**Background / Normal Flow False-Positive Rate (`n=8,640` Poisson + log-normal bursty flow evaluations per estimator):**

| Estimator | Mean `P-Score` (Before → After) | p95 `P-Score` | Max `P-Score` | FPR @ Warning (`P≥50`) | FPR @ Critical (`P≥68`) |
| --- | --- | --- | --- | --- | --- |
| Raw FFT | `12.53 → 12.93` | `16.20` | `27.70` | `0.00%` | `0.00%` |
| Welch PSD | `2.05 → 3.00` | `8.90` | `25.00` | `0.00%` | `0.00%` |
| Lomb-Scargle | `10.19 → 10.93` | `14.60` | `25.00` | `0.00%` | `0.00%` |

### 2. Butterworth Bandpass Filter Ablation (`T=2.0s`, `20%` jitter, `0.08–1.50 Hz O4`)
![Butterworth Bandpass Filter Ablation](docs/media/bench-filter-ablation.png)

| Scenario (`T=2.0s`) | Peak vs. Full-Spec Median (OFF → ON) | Freq Recovery ±15% (OFF → ON) | Signal-Path `P` (OFF → ON) | Multiplexed `P` (OFF → ON) |
| --- | --- | --- | --- | --- |
| `clean_control` | `7.5 → 57.4 dB` (`+49.9 dB`) | `100.0% → 95.0%` | `47.8 → 87.4` | `85.9 → 97.6` |
| `low_freq_drift` | `7.8 → 57.6 dB` (`+49.8 dB`) | `0.0% → 90.0%` | `85.0 → 88.6` | `100.0 → 98.6` |
| `high_freq_bursts` | `-3.0 → 47.2 dB` (`+50.2 dB`) | `0.0% → 65.0%` | `88.5 → 76.3`‡ | `46.5 → 43.7` |
| `combined_drift_and_bursts` | `-3.4 → 46.7 dB` (`+50.1 dB`) | `0.0% → 45.0%` | `80.7 → 75.4`‡ | `43.1 → 44.2` |

### Honest Engineering Takeaways
- **Power Cepstrum + harmonic-comb recovery:** Adding `irfft(log(|FFT|² + ε))` and harmonic-comb scoring eliminates the 0%-jitter Dirac-comb trap on `5s`/`10s` beacons (`600–2400% → 0.0–2.4%` error on FFT/Welch) and lifts `high_freq_bursts` frequency recovery from `40% → 65%` (`25% → 45%` under combined drift + bursts).
- **†Remaining `T=30s` frequency-estimate caveats:** Macro `300s` mode with lowered Rayleigh Z/Lomb-Scargle bounds (`0.015 Hz`) and a `60s` ACF cap restores `T=30s` critical recall from `0.0% → 85–100%` (`0–20%` jitter). However, Lomb-Scargle `0%`-jitter median error remains `522.5%` (high harmonics remain near unity on the linear grid), and Welch at `T=30s, j=20%` reports `2580.7%` median error when ~half of trials fall off the cepstrum comb bonus.
- **‡Out-of-band rejection vs. in-band SNR & burst inflation:** `beacon_band_snr_db` compares beacon-band peak power (`f_true ± 0.08 Hz`) against the **full-spectrum (`0–5 Hz`) non-DC Welch median**. Because the `0.08–1.50 Hz` passband occupies ~28% of bins and ~72% sit in the attenuated stopband, the `~+49.8` to `+50.2 dB` jump (including `+49.9 dB` on `clean_control`) measures **out-of-band stopband rejection**, not pure in-band SNR gain. Without filtering, strong `3.1 / 4.2 Hz` tones inflate `PMR` and depress `spectral_entropy`, producing a *higher* raw `Signal-Path P` (`88.5`) on the wrong frequency (`0%` recovery).
- **Synthetic baseline caveat:** `0.00%` FPR across `8,640` synthetic Poisson/bursty flows does **not** model real-world benign periodic traffic (NTP, OS telemetry, DNS keepalives); real-PCAP validation is required before quoting production FPR.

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
    ├── css/tokens.css            # Phosphor Lab (Dark) & Vellum Lab (Light) OKLCH tokens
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
