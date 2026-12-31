# Spectral NetGuard

![Version](https://img.shields.io/badge/version-v2.0.0-3FD8A4)
![Python](https://img.shields.io/badge/python-3.12%2B-3FD8A4)
![Backend](https://img.shields.io/badge/Flask--SocketIO-realtime-C68FE8)
![DSP](https://img.shields.io/badge/NumPy%20%2F%20SciPy-DSP%20engine-3FD8A4)
![IPS](https://img.shields.io/badge/IPS-nftables%20%7C%20iptables%20%7C%20Virtual-F05646)
![Tests](https://img.shields.io/badge/pytest-27%20passed-3FD8A4)

**Spectral NetGuard** is a dual-discipline **Computer Communication & Networks (CCN)** and **Digital Signal Processing (DSP)** real-time anomaly detection and **Active Intrusion Prevention System (IPS)** platform. It transforms packet-arrival streams into uniform and irregular time-series telemetry to expose jittered Command-and-Control (C2) beacons, volumetric TCP SYN floods, and coordinated multi-host traffic clusters — then contains confirmed threats through a reversible **Detect → Decide → Contain → Rollback** workflow.

![Spectral NetGuard v2.0.0 Walkthrough](docs/media/walkthrough-v2.gif)

## Visual Gallery

### Overview — Phosphor Lab (Dark)
*Graphite surfaces (`#070B0A` / `#0F1714`) · Phosphor Emerald `162°` · Spectral Violet `300°` · Signal Vermilion `25°` · Live containment ring, threat actions, and chronological countermeasures feed.*

![Overview — Phosphor Lab (Dark)](docs/media/dashboard-dark.png)

### DSP Filter Lab — Waveform, Welch PSD, STFT Waterfall & P-Score Factors
*Full-width time-domain waveform, Welch PSD harmonic comb (`f0..5f0`), STFT waterfall spectrogram, inline `ACF | Cepstrum` dock, and live P-Score contribution bars.*

![DSP Filter Lab — Waveform, Welch PSD, STFT Waterfall & P-Score Factors](docs/media/dsp-filter-lab.png)

### Active Containment — DROP / SHAPE Rules, TTL Expiry & Masked Allowlist
*Active rule enforcement table with live intercepted packet counts, 1-click Rollback, manual rule controls, and privacy-masked Protected Allowlist.*

![Active Containment — DROP / SHAPE Rules, TTL Expiry & Masked Allowlist](docs/media/active-containment.png)

<details>
<summary><strong>More Views (Flow Matrix, PCAP Replay, Incidents &amp; Audit Log, Light Theme &amp; Mobile)</strong></summary>

### Flow Matrix
*5-tuple flow table, `DBSCAN` cluster indicators, and prioritized 3-tier Anomaly Feed.*

![Flow Matrix](docs/media/flow-matrix.png)

### PCAP Replay
*Drag-and-drop import zone, built-in `sample_mixed_capture.pcap` (`559` pkts), interactive Replay Scrubber, Anomaly Density Histogram, and PCAP Anomaly Markers.*

![PCAP Replay](docs/media/pcap-replay.png)

### Incidents & Audit Log
*Filterable `SYSTEM` / `ALERT` / `DROP` / `SHAPE` / `UNBLOCK` timeline, Event Frequency strip, and slide-over Detail Drawer.*

![Incidents & Audit Log](docs/media/incidents-audit.png)

### Vellum Lab (Light Theme)
*Archival drafting vellum surfaces · Deep Instrument Emerald `162°` · Royal Spectral Violet `300°` · Signal Vermilion `25°` · Live canvas re-theming without reload.*

![Vellum Lab (Light Theme)](docs/media/dashboard-light.png)

### Mobile Responsive (`390×844`)
*Stacked single-column responsive layout with off-canvas navigation drawer and zero horizontal overflow.*

<p align="center">
  <img src="docs/media/mobile-overview.png" width="320" alt="Mobile Responsive Overview" />
</p>

</details>

## What's New in v2.0.0 & Core Capabilities

- **Active IPS Containment Engine (`core/containment.py`)**
  - **Dual-Backend Enforcement:** On Linux with root, automatically prefers **`nftables`** (`inet spectral_netguard` table with O(1) `@blocked_ips` / `@blocked_ips6` hash sets and per-IP `limit rate over` shaping) with clean fallback to **`iptables` / `ip6tables`**. In **SIM / PCAP** mode (or Windows / non-root), runs a real in-process **Virtual IPS** interceptor: `DROP` isolates both source and destination packets while `SHAPE` enforces a per-IP token bucket so contained signals visibly drop out of the Waveform, Spectrum, STFT Waterfall, and Flow Table.
  - **3-Tier Containment Policy:** Switch live between **`Monitor`** (passive alerts only), **`Semi-Auto`** (default — flags critical threats with 1-click `Drop` / `Shape`), and **`Armed Auto`** (automatically drops critical C2 beacons and shapes volumetric SYN floods with configurable TTL auto-expiry).
  - **Non-Bypassable Protected Allowlist:** Loopback, RFC protected CIDRs, discovered local host interface IPs, and default gateways cannot be blocked or auto-contained (`HTTP 403`). In the UI, standard RFC ranges remain visible while auto-detected host/gateway/IPv6 addresses stay collapsed and masked behind `Auto-detected Host Interfaces (N) — Reveal` for screenshot safety.
  - **Reversible Audit Chain & Dry-Run Verification:** 1-click **Rollback** per rule, 2-click **`Release All`** reset, safe **`Test Containment`** dry-run (`POST /api/containment/test` against RFC 5737 `198.51.100.250`), standardized action categories (`SYSTEM` slate, `SUSPECT`/`DETECT` amber, `ALERT`/`DROP` vermilion, `SHAPE` violet, `UNBLOCK`/`DRY_RUN` emerald), and **JSON / CSV export** (`/api/containment/audit`).

- **6-View Multi-Device Workspace UI (`templates/index.html`, `static/`)**
  - **Sentinel-inspired layout architecture:** Persistent collapsible left navigation rail (off-canvas slide-over drawer on tablet/mobile) organizing **`Overview`**, **`DSP Filter Lab`**, **`Flow Matrix`**, **`PCAP Replay`**, **`Active Containment`**, and **`Incidents & Audit Log`**, plus a unified top command bar with mode switcher, `60s | 300s` window toggle, `Test Containment`, `Walkthrough`, theme switch, and Containment Mode pill.
  - **Interactive 5-Step `Walkthrough` Tour (`static/js/tour.js`):** Guided spotlight tour stepping through Overview, Active Threats & 1-Click Containment, Active Defense Log, DSP Filter Lab, and Active Containment & Rollback.
  - **Golden-Angle OKLCH 4-Color System + Typography:** `Inter` UI typography paired with `JetBrains Mono` (`tabular-nums`) for telemetry figures. **Phosphor Lab (Dark)** (graphite, emerald `162°`, violet `300°`, vermilion `25°`) and **Vellum Lab (Light)** (warm drafting vellum, deep emerald, royal violet, vermilion), with static calm dot-grid canvas, posture-reactive top wash, one-shot `650ms` new-row flashes, and full `prefers-reduced-motion` support.
  - **True Responsive Design:** Fluid `max-width` caps tuned per view (`1280px` containment/audit/PCAP, `1480px` overview, `1600px` flow matrix, `100%` DSP lab) and rAF-debounced `ResizeObserver` chart sizing verified across `2560×1440`, `1920×1080`, `1366×768`, `820×1180`, and `390×844`.

- **Multi-Source Capture & 5-Tuple Flow Engine (`core/capture.py`, `core/flow_tracker.py`)**
  - **Built-in Simulator** (zero root required): Poisson HTTPS/DNS/HTTP3 baseline, 20%–40% jittered C2 beacons with mid-run frequency shift (`2.0s ↔ 5.0s`), and controlled TCP SYN flood bursts.
  - **PCAP / PCAPNG Replay:** Native binary libpcap (µs/ns, LE/BE) and PCAPNG (SHB/IDB/EPB) parser with Ethernet/VLAN/Raw IP/Linux SLL decoding, drag-and-drop upload, built-in `sample_mixed_capture.pcap` (`559` pkts), interactive timeline scrubber, anomaly-density histogram, speed controls (`0.5×–5×`), and Scapy fallback for exotic link types.
  - **Live NIC Capture:** Optional Scapy `AsyncSniffer` with clear interface/availability diagnostics and a Slide-to-Confirm Safety Latch when performing real `LIVE` firewall blocks.
  - **5-Tuple Tracking:** Thread-safe ring buffers keyed by `(src_ip, dst_ip, dst_port, protocol)` with TCP flag ratio accounting (`SYN`, `SYN-ACK`, `ACK`, `RST`, `FIN`, `PSH`) and IAT mean/std/CV.

- **DSP Analysis, Overlays & Scoring (`core/dsp_engine.py`, `core/scorer.py`)**
  - Detrending (`none`, `mean`, `linear`), windowing (`hann`, `hamming`, `blackman`, `flattop`, `rect`), and 1st–6th order zero-phase Butterworth SOS filtering (`lowpass`, `highpass`, `bandpass`, `bandstop`).
  - Welch averaged PSD, one-sided Raw FFT, normalized Lomb-Scargle periodogram, **Power Cepstrum** (`irfft(log(|FFT|² + ε))`) with harmonic-comb fundamental (`f0`) selection, Short-Time Fourier Transform (STFT) waterfall matrix, Shannon spectral entropy, and secondary autocorrelation peaks.
  - **Interactive RF Overlays:** Harmonic comb hover pins (`f0..5f0` + `T = 1/f0`), inline **`ACF | Cepstrum`** panel toggle, live client-side **Butterworth `|H(f)|²` passband preview**, synchronized magnetic crosshair across Waveform and STFT Waterfall, and inline **`60s | 300s`** Micro/Macro scale toggle.
  - **Scoring & Clustering:** Multi-factor **P-Score (0–100)**, **SYN Flood Classifier** (`SYN/s` and `SYN / max(SYN-ACK, 1)`), and **DBSCAN** clustering across correlated beacon hosts (SciPy/scikit-learn with pure-NumPy fallbacks).

## Quick Start

```bash
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. The simulator starts automatically in the `combined` scenario (Poisson HTTPS/DNS baseline + correlated jittered C2 beacons + TCP SYN flood burst) with pre-warmed history.

- **SIM / PCAP Mode (Cross-Platform, Zero Root):** Runs full DSP detection and real-time **Virtual IPS** packet suppression/shaping on Windows, macOS, and Linux without elevated privileges.
- **LIVE Mode (Linux Root):** Enables Scapy live NIC capture and real kernel enforcement via `nftables` (`inet spectral_netguard`) or `iptables` / `ip6tables` fallback. Without root or on Windows, containment stays in safe dry-run mode and logs generated firewall commands without touching the host network stack.
- **Optional dependencies:** Without `scipy`, `scikit-learn`, or `scapy`, all DSP, DBSCAN clustering, PCAP/PCAPNG replay, and simulation features still run cleanly using built-in NumPy/stdlib implementations.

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
├── config.py                     # Sampling rates, thresholds, allowlist, IPS & server defaults
├── core/
│   ├── capture.py                # PCAP/PCAPNG parser, replay controller, Scapy live sniffer
│   ├── flow_tracker.py           # 5-tuple flow engine, TCP flag ratios, IAT ring buffers
│   ├── dsp_engine.py             # Detrend, window, Butterworth SOS, Welch, FFT, Lomb-Scargle, Cepstrum, STFT
│   ├── scorer.py                 # P-Score (Rayleigh Z + envelope), SYN flood, DBSCAN clustering
│   └── containment.py            # Dual-backend IPS (nftables/iptables + Virtual IPS), allowlist & audit chain
├── simulator/
│   ├── engine.py                 # Threaded scenario orchestrator
│   ├── normal_traffic.py         # Poisson HTTPS/DNS/HTTP3 traffic
│   ├── c2_beacon_sim.py          # Jittered C2 beacon with 2s <-> 5s frequency shift
│   └── syn_flood_sim.py          # Volumetric TCP SYN flood burst generator
├── tests/
│   ├── test_dsp_engine.py        # Synthetic signal verification for all DSP primitives
│   ├── test_flow_and_scorer.py   # Flow tracking, SYN flood, jittered C2 vs Poisson, DBSCAN
│   ├── test_containment.py       # Virtual DROP/SHAPE, allowlist, TTL expiry, SYSTEM log & dry-run tests
│   ├── test_api.py               # REST, PCAP upload/demo, containment, SocketIO tests
│   └── test_benchmarks.py        # Evaluation harness labelers, metrics & self-test
├── benchmarks/
│   ├── dsp_ablation.py           # Deterministic jitter, estimator & Butterworth ablation
│   ├── eval_pcap.py              # Real-world PCAP evaluation CLI (JSON / CTU-13 binetflow)
│   ├── pcaps/README.md           # Drop directory layout (captures/zips/bins gitignored)
│   └── results/                  # Ablation CSV/JSON and evaluation artifacts
├── requirements.txt              # Slim runtime dependencies
├── requirements-bench.txt        # Optional plotting dependencies (matplotlib, Pillow)
├── templates/index.html          # 6-view multi-device workspace shell
├── docs/media/                   # v2.0.0 screenshots, animated walkthrough GIF & benchmark charts
│   ├── walkthrough-v2.gif
│   ├── dashboard-dark.png
│   ├── dashboard-light.png
│   ├── dsp-filter-lab.png
│   ├── active-containment.png
│   ├── flow-matrix.png
│   ├── pcap-replay.png
│   ├── incidents-audit.png
│   ├── mobile-overview.png
│   ├── bench-jitter-ablation.png
│   └── bench-filter-ablation.png
└── static/
    ├── css/tokens.css            # Phosphor Lab (Dark) & Vellum Lab (Light) OKLCH tokens
    ├── css/style.css             # Multi-view layout, depth tokens & 5-tier responsive rules
    └── js/
        ├── charts.js             # High-DPI Canvas 2D Waveform, Spectrum, STFT, ACF/Cepstrum charts
        ├── lab.js                # DSP Filter Lab & PCAP replay scrubber controller
        ├── workspace.js          # 6-view navigation, Active Containment, Audit Log & detail drawer
        ├── tour.js               # 5-step interactive Walkthrough spotlight overlay
        └── app.js                # State store, WebSocket client & cross-panel sync
```

## REST API Overview

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/status` | Server mode, simulator, PCAP, live NIC, DSP & containment state |
| `GET` | `/api/telemetry` | Full snapshot frame (optional `?flow_id=...` or `__global__`) |
| `POST` | `/api/mode` | Switch ingestion mode: `{"mode": "sim" \| "pcap" \| "live"}` |
| `POST` | `/api/sim/start` | Start scenario (`baseline`, `c2_beacon`, `syn_flood`, `combined`) |
| `POST` | `/api/sim/stop` | Stop simulator thread |
| `POST` | `/api/sim/shift` | Toggle or set C2 beacon interval (`2.0s ↔ 5.0s`) |
| `POST` | `/api/dsp/config` | Update estimator, window, detrend, Butterworth filter, `fs`, `window_sec` |
| `POST` | `/api/pcap/demo` | Load built-in 60s mixed `.pcap` capture (`sample_mixed_capture.pcap`) |
| `POST` | `/api/pcap/upload` | Upload multipart `.pcap` / `.pcapng` capture |
| `POST` | `/api/pcap/control` | Replay control: `play`, `pause`, `seek`, `speed` (`0.5/1/2/5`) |
| `GET` | `/api/flows` | Scored active 5-tuple flows and DBSCAN clusters |
| `GET` | `/api/flows/<id>/analysis` | Single-flow DSP & P-Score factor breakdown |
| `GET` | `/api/containment` | Active rules, policy mode, allowlist (RFC + host interfaces), metrics & audit log |
| `POST` | `/api/containment/drop` | Apply `DROP` rule to target IP (alias: `/api/containment/block`; `403` for allowlisted IPs) |
| `POST` | `/api/containment/shape` | Apply per-IP token-bucket `SHAPE` rate-limit rule |
| `POST` | `/api/containment/rollback` | Remove an active `DROP` / `SHAPE` rule (alias: `/api/containment/unblock`) |
| `POST` | `/api/containment/release_all` | Clear all active containment rules and restore traffic |
| `POST` | `/api/containment/mode` | Set IPS mode: `{"mode": "monitor" \| "semi_auto" \| "armed_auto"}` |
| `POST` | `/api/containment/settings` | Update `mode`, `auto_contain`, `auto_ttl_sec`, `shape_rate_pps`, `shape_burst` |
| `POST` | `/api/containment/test` | Safe dry-run verification against RFC 5737 `198.51.100.250` (logs `DRY_RUN`) |
| `GET` | `/api/containment/audit` | Export/filter audit chain (`?format=json\|csv&action=...&download=1`) |

## Verification

```bash
python -m py_compile app.py config.py core/*.py simulator/*.py tests/*.py
node --check static/js/charts.js static/js/lab.js static/js/workspace.js static/js/tour.js static/js/app.js
python -m pytest -v
```

Latest verified test run: **`27 passed`** across `test_api.py`, `test_benchmarks.py`, `test_containment.py`, `test_dsp_engine.py`, and `test_flow_and_scorer.py`.
