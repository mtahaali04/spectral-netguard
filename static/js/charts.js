/* Spectral NetGuard — High-DPI Instrument Canvas Charts
 * Zero external dependencies. Dynamically reads CSS custom properties for
 * seamless Dark Obsidian <-> Light Lab theme switching.
 */

(function (global) {
  "use strict";

  function cssVar(name, fallback) {
    const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function isLightTheme() {
    return document.documentElement.getAttribute("data-theme") === "light";
  }

  function readPalette() {
    return {
      bg: cssVar("--plot-bg", "#050908"),
      grid: cssVar("--plot-grid", "#131d1a"),
      gridMajor: cssVar("--plot-grid-major", "#242c2a"),
      axis: cssVar("--plot-axis", "#8d9994"),
      text: cssVar("--text-primary", "#e6ebe8"),
      muted: cssVar("--text-muted", "#868e8b"),
      raw: cssVar("--trace-raw", "#5b6965"),
      primary: cssVar("--accent-primary", "#4ed79e"),
      secondary: cssVar("--trace-secondary", "#7fb3a0"),
      peak: cssVar("--accent-harmonic", "#bb99f6"),
      comb: cssVar("--trace-comb", "rgba(187, 153, 246, 0.68)"),
      bandFlag: cssVar("--trace-band-flag", "rgba(187, 153, 246, 0.16)"),
      floor: cssVar("--trace-floor", "#4f5e59"),
      crit: cssVar("--accent-critical", "#f05653"),
      area: cssVar("--trace-area", "rgba(78, 215, 158, 0.10)"),
      passband: cssVar("--preview-passband", "rgba(78, 215, 158, 0.13)"),
      stopband: cssVar("--preview-stopband", "rgba(5, 9, 8, 0.56)"),
      fontMono: cssVar("--font-mono", "Consolas, monospace"),
    };
  }

  function fillPlotBackdrop(ctx, w, h, p) {
    ctx.fillStyle = p.bg;
    ctx.fillRect(0, 0, w, h);
  }

  function adaptiveAxisMetrics(width) {
    if (width < 380) return { fontSize: 9, xTicks: 4, yTicks: 3, padLeft: 42 };
    if (width > 740) return { fontSize: 11, xTicks: 6, yTicks: 4, padLeft: 52 };
    return { fontSize: 10, xTicks: 5, yTicks: 4, padLeft: 48 };
  }

  // Scientific STFT LUTs (decoupled from UI chrome):
  // Dark ("Phosphor Lab"): obsidian-graphite -> dark pine -> phosphor emerald -> spectral violet -> violet-white
  // Light ("Vellum Lab"):  warm vellum -> soft sage -> deep forest emerald -> royal violet -> aubergine-violet
  function buildThermalLut(lightMode) {
    const stopsDark = [
      [0.0, [8, 13, 12]],
      [0.26, [14, 52, 40]],
      [0.58, [44, 156, 114]],
      [0.78, [78, 215, 158]],
      [0.91, [187, 153, 246]],
      [1.0, [244, 236, 255]],
    ];
    const stopsLight = [
      [0.0, [248, 246, 240]],
      [0.25, [206, 226, 214]],
      [0.55, [28, 122, 86]],
      [0.82, [107, 60, 168]],
      [1.0, [58, 24, 102]],
    ];
    const stops = lightMode ? stopsLight : stopsDark;
    const lut = new Uint8ClampedArray(256 * 3);
    for (let i = 0; i < 256; i++) {
      const t = i / 255;
      let a = stops[0];
      let b = stops[stops.length - 1];
      for (let s = 0; s < stops.length - 1; s++) {
        if (t >= stops[s][0] && t <= stops[s + 1][0]) {
          a = stops[s];
          b = stops[s + 1];
          break;
        }
      }
      const span = Math.max(b[0] - a[0], 1e-6);
      const u = (t - a[0]) / span;
      lut[i * 3] = Math.round(a[1][0] + (b[1][0] - a[1][0]) * u);
      lut[i * 3 + 1] = Math.round(a[1][1] + (b[1][1] - a[1][1]) * u);
      lut[i * 3 + 2] = Math.round(a[1][2] + (b[1][2] - a[1][2]) * u);
    }
    return lut;
  }

  const LUT_DARK = buildThermalLut(false);
  const LUT_LIGHT = buildThermalLut(true);

  class BaseCanvasChart {
    constructor(canvas, tooltipEl) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.tooltip = tooltipEl || null;
      this.width = 300;
      this.height = 180;
      this.dpr = Math.min(window.devicePixelRatio || 1, 2);
      this.hoverX = null;
      this.hoverY = null;
      this.lastData = null;

      this._resizeRaf = 0;
      this._scheduleResize = () => {
        if (this._resizeRaf) return;
        this._resizeRaf = window.requestAnimationFrame(() => {
          this._resizeRaf = 0;
          const parent = this.canvas.parentElement;
          if (!parent || parent.clientWidth < 10 || parent.clientHeight < 10) return;
          this._syncSize();
          this.render();
        });
      };
      this._resizeObserver = new ResizeObserver(this._scheduleResize);
      if (this.canvas.parentElement) {
        this._resizeObserver.observe(this.canvas.parentElement);
      }
      window.addEventListener("resize", this._scheduleResize);
      window.addEventListener("orientationchange", this._scheduleResize);
      this._syncSize();

      this.canvas.addEventListener("pointermove", (e) => {
        const rect = this.canvas.getBoundingClientRect();
        this.hoverX = e.clientX - rect.left;
        this.hoverY = e.clientY - rect.top;
        this._onHover(this.hoverX, this.hoverY);
        this.render();
      });
      this.canvas.addEventListener("pointerleave", () => {
        this.hoverX = null;
        this.hoverY = null;
        this._hideTooltip();
        this.render();
      });
    }

    _syncSize() {
      const parent = this.canvas.parentElement;
      if (!parent || parent.clientWidth < 10 || parent.clientHeight < 10) return;
      const w = Math.max(120, Math.floor(parent.clientWidth));
      const h = Math.max(48, Math.floor(parent.clientHeight));
      this.width = w;
      this.height = h;
      this.dpr = Math.min(window.devicePixelRatio || 1, 2);
      this.canvas.width = Math.floor(w * this.dpr);
      this.canvas.height = Math.floor(h * this.dpr);
      this.canvas.style.width = `${w}px`;
      this.canvas.style.height = `${h}px`;
    }

    _showTooltip(x, y, text) {
      if (!this.tooltip) return;
      this.tooltip.textContent = text;
      this.tooltip.classList.remove("hidden");
      const tw = this.tooltip.offsetWidth || 120;
      const th = this.tooltip.offsetHeight || 24;
      const left = Math.min(Math.max(8, x + 12), Math.max(8, this.width - tw - 8));
      const top = Math.min(Math.max(8, y - th - 10), Math.max(8, this.height - th - 8));
      this.tooltip.style.left = `${left}px`;
      this.tooltip.style.top = `${top}px`;
    }

    _hideTooltip() {
      if (!this.tooltip) return;
      this.tooltip.classList.add("hidden");
    }

    _onHover() {}

    setData(data) {
      this.lastData = data;
      this.render();
    }

    render() {}
  }

  function drawTimePill(ctx, cx, yTop, text, p) {
    ctx.save();
    ctx.font = `9.5px ${p.fontMono}`;
    const tw = ctx.measureText(text).width;
    const pw = tw + 10;
    const ph = 15;
    const x = Math.max(2, Math.min(ctx.canvas.clientWidth - pw - 2, cx - pw / 2));
    ctx.fillStyle = p.bg;
    ctx.strokeStyle = p.primary;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(x, yTop, pw, ph, 3);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = p.primary;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(text, x + pw / 2, yTop + ph / 2 + 0.5);
    ctx.restore();
  }

  // Zero-phase Butterworth |H(f)|^2 magnitude response preview (0..1)
  function butterworthMagSq(f, cfg) {
    if (!cfg || cfg.filter_type === "none") return 1.0;
    const n2 = Math.max(2, 2 * (Number(cfg.filter_order) || 4));
    const fl = Math.max(0.005, Number(cfg.low_cut) || 0.08);
    const fh = Math.max(fl + 0.02, Number(cfg.high_cut) || 2.5);
    const ff = Math.max(1e-5, f);
    if (cfg.filter_type === "lowpass") {
      return 1.0 / (1.0 + Math.pow(ff / fh, 2 * n2));
    }
    if (cfg.filter_type === "highpass") {
      return 1.0 / (1.0 + Math.pow(fl / ff, 2 * n2));
    }
    if (cfg.filter_type === "bandpass") {
      const bw = Math.max(0.02, fh - fl);
      const f0 = Math.sqrt(fl * fh);
      const u = Math.abs(ff * ff - f0 * f0) / (ff * bw);
      return 1.0 / (1.0 + Math.pow(u, 2 * n2));
    }
    if (cfg.filter_type === "bandstop") {
      const bw = Math.max(0.02, fh - fl);
      const f0 = Math.sqrt(fl * fh);
      const denom = Math.max(1e-5, Math.abs(ff * ff - f0 * f0));
      const u = (ff * bw) / denom;
      return 1.0 / (1.0 + Math.pow(u, 2 * n2));
    }
    return 1.0;
  }

  class WaveformChart extends BaseCanvasChart {
    constructor(canvas, tooltipEl, onTimeHover) {
      super(canvas, tooltipEl);
      this.zoom = 1.0;
      this.pad = { left: 48, right: 14, top: 12, bottom: 26 };
      this.syncedTime = null;
      this.onTimeHover = onTimeHover || null;
      this.canvas.addEventListener("pointerleave", () => {
        if (this.onTimeHover) this.onTimeHover(null);
      });
    }

    setSyncedTime(relSec) {
      this.syncedTime = relSec;
      this.render();
    }

    zoomIn() {
      this.zoom = Math.min(8.0, this.zoom * 1.5);
      this.render();
    }

    zoomOut() {
      this.zoom = Math.max(1.0, this.zoom / 1.5);
      this.render();
    }

    resetZoom() {
      this.zoom = 1.0;
      this.render();
    }

    _visibleSlice() {
      const d = this.lastData;
      if (!d || !d.times || d.times.length < 2) return null;
      const total = d.times.length;
      const keep = Math.max(16, Math.round(total / this.zoom));
      const start = Math.max(0, total - keep);
      return {
        times: d.times.slice(start),
        raw: d.raw.slice(start),
        filtered: d.filtered.slice(start),
        metric: d.metric || "count",
      };
    }

    _onHover(hx, hy) {
      const sl = this._visibleSlice();
      if (!sl) {
        this._hideTooltip();
        return;
      }
      const pw = this.width - this.pad.left - this.pad.right;
      if (hx < this.pad.left || hx > this.width - this.pad.right || pw <= 0) {
        this._hideTooltip();
        return;
      }
      const frac = (hx - this.pad.left) / pw;
      const idx = Math.min(sl.times.length - 1, Math.max(0, Math.round(frac * (sl.times.length - 1))));
      const unit = sl.metric === "bytes" ? "B" : "pkt";
      if (this.onTimeHover) this.onTimeHover(sl.times[idx]);
      this._showTooltip(
        hx,
        hy,
        `t=${sl.times[idx].toFixed(1)}s  filt=${sl.filtered[idx].toFixed(2)} ${unit}  raw=${sl.raw[idx].toFixed(2)}`
      );
    }

    render() {
      const ctx = this.ctx;
      const p = readPalette();
      const m = adaptiveAxisMetrics(this.width);
      this.pad.left = m.padLeft;
      ctx.save();
      ctx.scale(this.dpr, this.dpr);
      fillPlotBackdrop(ctx, this.width, this.height, p);

      const pw = this.width - this.pad.left - this.pad.right;
      const ph = this.height - this.pad.top - this.pad.bottom;
      if (pw <= 10 || ph <= 10) {
        ctx.restore();
        return;
      }

      const sl = this._visibleSlice();
      let yMin = 0;
      let yMax = 1;
      if (sl) {
        let lo = Infinity;
        let hi = -Infinity;
        for (let i = 0; i < sl.raw.length; i++) {
          if (sl.raw[i] < lo) lo = sl.raw[i];
          if (sl.raw[i] > hi) hi = sl.raw[i];
          if (sl.filtered[i] < lo) lo = sl.filtered[i];
          if (sl.filtered[i] > hi) hi = sl.filtered[i];
        }
        if (!Number.isFinite(lo) || !Number.isFinite(hi)) {
          lo = 0;
          hi = 1;
        }
        const span = Math.max(hi - lo, 1.0);
        yMin = lo < 0 ? lo - span * 0.08 : 0;
        yMax = hi + span * 0.12;
        if (Math.abs(hi - lo) < 1e-6 && Math.abs(lo) < 1e-6) {
          yMin = 0;
          yMax = 4.0;
        }
      }

      // Graticule
      ctx.strokeStyle = p.grid;
      ctx.lineWidth = 1;
      const yTicks = m.yTicks;
      const xTicks = m.xTicks;
      ctx.font = `${m.fontSize}px ${p.fontMono}`;
      ctx.fillStyle = p.axis;

      for (let i = 0; i <= yTicks; i++) {
        const y = this.pad.top + (ph * i) / yTicks;
        const val = yMax - ((yMax - yMin) * i) / yTicks;
        ctx.beginPath();
        ctx.moveTo(this.pad.left, Math.round(y) + 0.5);
        ctx.lineTo(this.pad.left + pw, Math.round(y) + 0.5);
        ctx.stroke();
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        const label = Math.abs(val) >= 100 ? val.toFixed(0) : val.toFixed(1);
        ctx.fillText(label, this.pad.left - 6, y);
      }

      const tStart = sl ? sl.times[0] : -60;
      const tEnd = sl ? sl.times[sl.times.length - 1] : 0;
      for (let i = 0; i <= xTicks; i++) {
        const x = this.pad.left + (pw * i) / xTicks;
        const tv = tStart + ((tEnd - tStart) * i) / xTicks;
        ctx.beginPath();
        ctx.moveTo(Math.round(x) + 0.5, this.pad.top);
        ctx.lineTo(Math.round(x) + 0.5, this.pad.top + ph);
        ctx.stroke();
        ctx.textAlign = i === 0 ? "left" : i === xTicks ? "right" : "center";
        ctx.textBaseline = "top";
        ctx.fillText(`${tv.toFixed(0)}s`, x, this.pad.top + ph + 6);
      }

      // Frame border
      ctx.strokeStyle = p.gridMajor;
      ctx.strokeRect(this.pad.left + 0.5, this.pad.top + 0.5, pw, ph);

      if (sl) {
        const mapX = (i) => this.pad.left + (i / (sl.times.length - 1)) * pw;
        const mapY = (v) => this.pad.top + ph - ((v - yMin) / Math.max(yMax - yMin, 1e-6)) * ph;

        // Zero line if negative values appear (after bandpass/highpass)
        if (yMin < 0 && yMax > 0) {
          const zy = mapY(0);
          ctx.strokeStyle = p.gridMajor;
          ctx.setLineDash([3, 3]);
          ctx.beginPath();
          ctx.moveTo(this.pad.left, zy);
          ctx.lineTo(this.pad.left + pw, zy);
          ctx.stroke();
          ctx.setLineDash([]);
        }

        // Raw trace (dashed muted)
        ctx.strokeStyle = p.raw;
        ctx.lineWidth = 1.25;
        ctx.setLineDash([4, 3]);
        ctx.beginPath();
        for (let i = 0; i < sl.raw.length; i++) {
          const x = mapX(i);
          const y = mapY(sl.raw[i]);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
        ctx.setLineDash([]);

        // Filtered trace (solid primary)
        ctx.strokeStyle = p.primary;
        ctx.lineWidth = 1.75;
        ctx.beginPath();
        for (let i = 0; i < sl.filtered.length; i++) {
          const x = mapX(i);
          const y = mapY(sl.filtered[i]);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();

        // Hover or synchronized magnetic time crosshair
        const activeTime = this.syncedTime;
        if (this.hoverX !== null && this.hoverX >= this.pad.left && this.hoverX <= this.pad.left + pw) {
          const frac = (this.hoverX - this.pad.left) / pw;
          const idx = Math.min(sl.times.length - 1, Math.max(0, Math.round(frac * (sl.times.length - 1))));
          const cx = mapX(idx);
          const cy = mapY(sl.filtered[idx]);
          ctx.strokeStyle = p.primary;
          ctx.lineWidth = 1;
          ctx.setLineDash([2, 2]);
          ctx.beginPath();
          ctx.moveTo(cx, this.pad.top);
          ctx.lineTo(cx, this.pad.top + ph);
          ctx.stroke();
          ctx.setLineDash([]);
          ctx.fillStyle = p.primary;
          ctx.beginPath();
          ctx.arc(cx, cy, 3.5, 0, Math.PI * 2);
          ctx.fill();
        } else if (activeTime !== null && activeTime >= tStart && activeTime <= tEnd) {
          const fx = (activeTime - tStart) / Math.max(tEnd - tStart, 1e-6);
          const cx = this.pad.left + fx * pw;
          ctx.strokeStyle = p.primary;
          ctx.lineWidth = 1;
          ctx.setLineDash([3, 3]);
          ctx.beginPath();
          ctx.moveTo(cx, this.pad.top);
          ctx.lineTo(cx, this.pad.top + ph);
          ctx.stroke();
          ctx.setLineDash([]);
          drawTimePill(ctx, cx, this.pad.top + 3, `t = ${activeTime.toFixed(1)}s`, p);
        }
      } else {
        ctx.fillStyle = p.muted;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("No signal samples in window", this.pad.left + pw / 2, this.pad.top + ph / 2);
      }

      ctx.restore();
    }
  }

  class SpectrumChart extends BaseCanvasChart {
    constructor(canvas, tooltipEl, onPeakClick) {
      super(canvas, tooltipEl);
      this.pad = { left: 48, right: 14, top: 18, bottom: 26 };
      this.onPeakClick = onPeakClick || null;
      this.renderedPeaks = [];
      this.hoverCombFreq = null;
      this.selectedFlowFreq = null;
      this.selectedFlowFlagged = false;
      this.filterPreview = null;

      this.canvas.style.cursor = "crosshair";
      this.canvas.addEventListener("pointerleave", () => {
        this.hoverCombFreq = null;
        this.render();
      });
      this.canvas.addEventListener("click", (e) => {
        if (!this.onPeakClick || !this.renderedPeaks.length) return;
        const rect = this.canvas.getBoundingClientRect();
        const cx = e.clientX - rect.left;
        const cy = e.clientY - rect.top;
        // Find closest rendered peak within 18px
        let best = null;
        let bestDist = 22;
        for (const pk of this.renderedPeaks) {
          const dist = Math.hypot(cx - pk.x, cy - pk.y);
          if (dist < bestDist) {
            bestDist = dist;
            best = pk;
          }
        }
        if (best) {
          this.onPeakClick(best.freq);
        } else {
          // Also allow clicking anywhere along frequency axis to match flows at that freq
          const pw = this.width - this.pad.left - this.pad.right;
          if (cx >= this.pad.left && cx <= this.pad.left + pw && this.lastData) {
            const freqs = this._activeSeries().freqs;
            if (freqs && freqs.length >= 2) {
              const fMin = freqs[0];
              const fMax = freqs[freqs.length - 1];
              const clickedFreq = fMin + ((cx - this.pad.left) / pw) * (fMax - fMin);
              this.onPeakClick(Number(clickedFreq.toFixed(3)));
            }
          }
        }
      });
    }

    _activeSeries() {
      const d = this.lastData;
      if (!d) return { freqs: [], values: [], isDb: true, floor: null, peaks: [] };
      const method = d.active_method || "welch";
      if (method === "lomb_scargle" && d.lomb_scargle) {
        return {
          freqs: d.lomb_scargle.freqs || [],
          values: d.lomb_scargle.power || [],
          isDb: false,
          floor: null,
          peaks: d.peaks || [],
          method,
        };
      }
      if (method === "fft" && d.fft) {
        return {
          freqs: d.fft.freqs || [],
          values: d.fft.power_db || [],
          isDb: true,
          floor: d.noise_floor_db,
          peaks: d.peaks || [],
          method,
        };
      }
      const w = d.welch || { freqs: [], power_db: [] };
      return {
        freqs: w.freqs || [],
        values: w.power_db || [],
        isDb: true,
        floor: d.noise_floor_db,
        peaks: d.peaks || [],
        method: "welch",
      };
    }

    setSelectedFlowFreq(freq, isFlagged) {
      this.selectedFlowFreq = freq && freq > 0 ? Number(freq) : null;
      this.selectedFlowFlagged = Boolean(isFlagged);
      this.render();
    }

    setFilterPreview(cfg) {
      this.filterPreview = cfg && cfg.filter_type && cfg.filter_type !== "none" ? { ...cfg } : null;
      this.render();
    }

    _onHover(hx, hy) {
      const ser = this._activeSeries();
      const pw = this.width - this.pad.left - this.pad.right;
      if (!ser.freqs.length || hx < this.pad.left || hx > this.pad.left + pw) {
        this.hoverCombFreq = null;
        this._hideTooltip();
        return;
      }
      // Snap harmonic comb onto nearby rendered peak (within 22px)
      let nearPeak = null;
      let bestDist = 22;
      for (const pk of this.renderedPeaks) {
        const d = Math.abs(hx - pk.x);
        if (d < bestDist) {
          bestDist = d;
          nearPeak = pk;
        }
      }
      this.hoverCombFreq = nearPeak ? nearPeak.freq : null;

      const frac = (hx - this.pad.left) / pw;
      const idx = Math.min(ser.freqs.length - 1, Math.max(0, Math.round(frac * (ser.freqs.length - 1))));
      const f = ser.freqs[idx];
      const v = ser.values[idx];
      const period = f > 0.01 ? `${(1 / f).toFixed(2)}s` : "DC";
      const valStr = ser.isDb ? `${v.toFixed(1)} dB` : v.toFixed(3);
      this._showTooltip(hx, hy, `f=${f.toFixed(2)} Hz (T=${period})  ${valStr}`);
    }

    render() {
      const ctx = this.ctx;
      const p = readPalette();
      const m = adaptiveAxisMetrics(this.width);
      this.pad.left = m.padLeft;
      ctx.save();
      ctx.scale(this.dpr, this.dpr);
      fillPlotBackdrop(ctx, this.width, this.height, p);

      const pw = this.width - this.pad.left - this.pad.right;
      const ph = this.height - this.pad.top - this.pad.bottom;
      this.renderedPeaks = [];

      const ser = this._activeSeries();
      const freqs = ser.freqs;
      const vals = ser.values;

      let yMin = ser.isDb ? -45 : 0;
      let yMax = ser.isDb ? 15 : 1.0;
      if (vals.length >= 2) {
        let lo = Infinity;
        let hi = -Infinity;
        for (let i = 1; i < vals.length; i++) {
          if (vals[i] < lo) lo = vals[i];
          if (vals[i] > hi) hi = vals[i];
        }
        if (ser.isDb) {
          yMin = Math.max(-90, Math.floor((lo - 4) / 10) * 10);
          yMax = Math.ceil((hi + 6) / 10) * 10;
          if (yMax - yMin < 20) yMax = yMin + 20;
        } else {
          yMin = 0;
          yMax = hi > 0 ? Math.min(1.05, Math.max(0.04, hi * 1.25)) : 0.5;
        }
      }

      const fMin = freqs.length ? freqs[0] : 0;
      const fMax = freqs.length ? freqs[freqs.length - 1] : 5.0;

      // Grid
      ctx.strokeStyle = p.grid;
      ctx.lineWidth = 1;
      ctx.font = `${m.fontSize}px ${p.fontMono}`;
      ctx.fillStyle = p.axis;

      for (let i = 0; i <= m.yTicks; i++) {
        const y = this.pad.top + (ph * i) / m.yTicks;
        const val = yMax - ((yMax - yMin) * i) / m.yTicks;
        ctx.beginPath();
        ctx.moveTo(this.pad.left, Math.round(y) + 0.5);
        ctx.lineTo(this.pad.left + pw, Math.round(y) + 0.5);
        ctx.stroke();
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        ctx.fillText(ser.isDb ? `${val.toFixed(0)}` : val.toFixed(2), this.pad.left - 6, y);
      }

      const xTicks = (fMax - fMin >= 4.0 && Math.abs(Math.round(fMax) - fMax) < 0.05) ? Math.min(5, m.xTicks) : m.xTicks;
      for (let i = 0; i <= xTicks; i++) {
        const x = this.pad.left + (pw * i) / xTicks;
        const fv = fMin + ((fMax - fMin) * i) / xTicks;
        ctx.beginPath();
        ctx.moveTo(Math.round(x) + 0.5, this.pad.top);
        ctx.lineTo(Math.round(x) + 0.5, this.pad.top + ph);
        ctx.stroke();
        ctx.textAlign = i === 0 ? "left" : i === xTicks ? "right" : "center";
        ctx.textBaseline = "top";
        ctx.fillText(`${fv.toFixed(1)} Hz`, x, this.pad.top + ph + 6);
      }

      ctx.strokeStyle = p.gridMajor;
      ctx.strokeRect(this.pad.left + 0.5, this.pad.top + 0.5, pw, ph);

      if (freqs.length >= 2) {
        const mapX = (f) => this.pad.left + ((f - fMin) / Math.max(fMax - fMin, 1e-6)) * pw;
        const mapY = (v) => {
          const clamped = Math.max(yMin, Math.min(yMax, v));
          return this.pad.top + ph - ((clamped - yMin) / Math.max(yMax - yMin, 1e-6)) * ph;
        };

        // Live Butterworth Passband / Stopband Preview (before Apply DSP)
        if (this.filterPreview) {
          const fp = this.filterPreview;
          const samples = 140;
          const loF = Math.max(fMin, Number(fp.low_cut) || 0.08);
          const hiF = Math.min(fMax, Number(fp.high_cut) || 2.5);

          ctx.save();
          ctx.fillStyle = p.stopband;
          if (fp.filter_type === "lowpass") {
            ctx.fillRect(mapX(hiF), this.pad.top, Math.max(0, this.pad.left + pw - mapX(hiF)), ph);
            ctx.fillStyle = p.passband;
            ctx.fillRect(this.pad.left, this.pad.top, Math.max(0, mapX(hiF) - this.pad.left), ph);
          } else if (fp.filter_type === "highpass") {
            ctx.fillRect(this.pad.left, this.pad.top, Math.max(0, mapX(loF) - this.pad.left), ph);
            ctx.fillStyle = p.passband;
            ctx.fillRect(mapX(loF), this.pad.top, Math.max(0, this.pad.left + pw - mapX(loF)), ph);
          } else if (fp.filter_type === "bandpass") {
            ctx.fillRect(this.pad.left, this.pad.top, Math.max(0, mapX(loF) - this.pad.left), ph);
            ctx.fillRect(mapX(hiF), this.pad.top, Math.max(0, this.pad.left + pw - mapX(hiF)), ph);
            ctx.fillStyle = p.passband;
            ctx.fillRect(mapX(loF), this.pad.top, Math.max(0, mapX(hiF) - mapX(loF)), ph);
          } else if (fp.filter_type === "bandstop") {
            ctx.fillRect(mapX(loF), this.pad.top, Math.max(0, mapX(hiF) - mapX(loF)), ph);
          }

          // Magnitude |H(f)|^2 contour overlaid across full frequency axis in Spectral Violet (300°)
          ctx.strokeStyle = p.peak;
          ctx.lineWidth = 1.5;
          ctx.setLineDash([5, 3]);
          ctx.beginPath();
          for (let i = 0; i <= samples; i++) {
            const ff = fMin + ((fMax - fMin) * i) / samples;
            const h2 = butterworthMagSq(ff, fp);
            const px = mapX(ff);
            const py = this.pad.top + ph - h2 * (ph - 4) - 2;
            if (i === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
          }
          ctx.stroke();
          ctx.setLineDash([]);

          // Compact preview label chip (bottom-left so top harmonic comb labels f0..5f0 stay clear)
          const chipTxt = `Preview: ${fp.filter_type} O${fp.filter_order}`;
          ctx.font = `9.5px ${p.fontMono}`;
          const ctw = ctx.measureText(chipTxt).width + 12;
          const chipY = this.pad.top + ph - 22;
          ctx.fillStyle = p.bg;
          ctx.strokeStyle = p.peak;
          ctx.beginPath();
          ctx.roundRect(this.pad.left + 6, chipY, ctw, 16, 3);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = p.peak;
          ctx.textAlign = "left";
          ctx.textBaseline = "middle";
          ctx.fillText(chipTxt, this.pad.left + 12, chipY + 8.5);
          ctx.restore();
        }

        // Selected Flow Dominant Frequency Band highlight
        if (this.selectedFlowFreq && this.selectedFlowFreq >= fMin && this.selectedFlowFreq <= fMax) {
          const bw = Math.max(0.06, (fMax - fMin) * 0.015);
          const x1 = Math.max(this.pad.left, mapX(this.selectedFlowFreq - bw));
          const x2 = Math.min(this.pad.left + pw, mapX(this.selectedFlowFreq + bw));
          ctx.save();
          ctx.fillStyle = this.selectedFlowFlagged ? p.bandFlag : p.passband;
          ctx.fillRect(x1, this.pad.top, Math.max(2, x2 - x1), ph);
          ctx.restore();
        }

        // Noise floor line
        if (ser.isDb && ser.floor !== null && Number.isFinite(ser.floor)) {
          const fy = mapY(ser.floor);
          ctx.strokeStyle = p.floor;
          ctx.lineWidth = 1;
          ctx.setLineDash([4, 4]);
          ctx.beginPath();
          ctx.moveTo(this.pad.left, fy);
          ctx.lineTo(this.pad.left + pw, fy);
          ctx.stroke();
          ctx.setLineDash([]);
        }

        // Subtle flat matte area tint (no decorative gradient wash)
        ctx.beginPath();
        for (let i = 0; i < freqs.length; i++) {
          const x = mapX(freqs[i]);
          const y = mapY(vals[i]);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.lineTo(mapX(freqs[freqs.length - 1]), this.pad.top + ph);
        ctx.lineTo(mapX(freqs[0]), this.pad.top + ph);
        ctx.closePath();
        ctx.fillStyle = p.area;
        ctx.fill();

        // Main spectral trace
        ctx.strokeStyle = ser.method === "lomb_scargle" ? p.secondary : p.primary;
        ctx.lineWidth = 1.75;
        ctx.beginPath();
        for (let i = 0; i < freqs.length; i++) {
          const x = mapX(freqs[i]);
          const y = mapY(vals[i]);
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();

        // Clickable Peak Diamond Markers (collision-avoided labels for top 2 peaks)
        const peaks = ser.peaks.slice(0, 3);
        const placedLabels = [];
        ctx.font = `10px ${p.fontMono}`;
        peaks.forEach((pk, idx) => {
          const px = mapX(pk.freq);
          const py = mapY(pk.value);
          this.renderedPeaks.push({ x: px, y: py, freq: pk.freq, value: pk.value });

          ctx.fillStyle = idx === 0 ? p.peak : p.secondary;
          ctx.beginPath();
          ctx.moveTo(px, py - 5);
          ctx.lineTo(px + 4.5, py);
          ctx.lineTo(px, py + 5);
          ctx.lineTo(px - 4.5, py);
          ctx.closePath();
          ctx.fill();

          if (idx < 2) {
            const label = `${pk.freq.toFixed(2)}Hz`;
            const tw = ctx.measureText(label).width;
            const candidates = [
              { x: px + 6, y: py - 5 },
              { x: px - 6 - tw, y: py - 5 },
              { x: px - tw / 2, y: py - 18 },
              { x: px + 6, y: py - 18 },
              { x: px - 6 - tw, y: py - 18 },
            ];
            let chosen = null;
            for (const c of candidates) {
              const cx = Math.max(this.pad.left + 2, Math.min(this.pad.left + pw - tw - 2, c.x));
              const cy = Math.max(this.pad.top + 11, Math.min(this.pad.top + ph - 6, c.y));
              const collides = placedLabels.some(
                (b) => !(cx + tw + 6 < b.x1 || cx - 6 > b.x2 || cy < b.y1 - 12 || cy - 12 > b.y2)
              );
              if (!collides) {
                chosen = { x: cx, y: cy };
                break;
              }
            }
            if (!chosen) return;
            placedLabels.push({ x1: chosen.x, x2: chosen.x + tw, y1: chosen.y - 11, y2: chosen.y });
            ctx.fillStyle = idx === 0 ? p.peak : p.text;
            ctx.textAlign = "left";
            ctx.textBaseline = "bottom";
            ctx.fillText(label, chosen.x, chosen.y);
          }
        });

        // Harmonic Comb Overlay (hovered peak OR selected flagged beacon flow)
        const combF0 = this.hoverCombFreq || (this.selectedFlowFlagged ? this.selectedFlowFreq : null);
        if (combF0 && combF0 >= 0.015 && combF0 <= fMax) {
          ctx.save();
          ctx.strokeStyle = p.comb;
          ctx.fillStyle = p.peak;
          ctx.lineWidth = 1.15;
          ctx.setLineDash([4, 3]);
          ctx.font = `9px ${p.fontMono}`;
          for (let mHarm = 1; mHarm <= 5; mHarm++) {
            const hf = combF0 * mHarm;
            if (hf > fMax * 1.001) break;
            const hx = mapX(hf);
            ctx.beginPath();
            ctx.moveTo(hx, this.pad.top);
            ctx.lineTo(hx, this.pad.top + ph);
            ctx.stroke();
            ctx.textAlign = hx > this.pad.left + pw - 22 ? "right" : "left";
            ctx.textBaseline = "top";
            const lbl = mHarm === 1 ? "f0" : `${mHarm}f0`;
            ctx.fillText(lbl, hx + (hx > this.pad.left + pw - 22 ? -3 : 3), this.pad.top + 3);
          }
          ctx.setLineDash([]);

          // Compact f0 + implied period readout pill (shifts down if any comb pin label crowds it)
          const pillText = `f0=${combF0.toFixed(2)} Hz · T=${(1 / combF0).toFixed(1)}s`;
          ctx.font = `9.5px ${p.fontMono}`;
          const ptw = ctx.measureText(pillText).width + 12;
          const px = this.pad.left + pw - ptw - 6;
          let py = this.pad.top + 4;
          for (let mHarm = 1; mHarm <= 5; mHarm++) {
            const hf = combF0 * mHarm;
            if (hf > fMax * 1.001) break;
            const hx = mapX(hf);
            if (hx >= px - 18 && hx <= px + ptw + 8) {
              py = this.pad.top + 20;
              break;
            }
          }
          ctx.fillStyle = p.bg;
          ctx.strokeStyle = p.peak;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.roundRect(px, py, ptw, 16, 3);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = p.peak;
          ctx.textAlign = "left";
          ctx.textBaseline = "middle";
          ctx.fillText(pillText, px + 6, py + 8.5);
          ctx.restore();
        }

        // Hover crosshair (Spectrum)
        if (this.hoverX !== null && this.hoverX >= this.pad.left && this.hoverX <= this.pad.left + pw) {
          ctx.strokeStyle = p.axis;
          ctx.lineWidth = 1;
          ctx.setLineDash([2, 2]);
          ctx.beginPath();
          ctx.moveTo(this.hoverX, this.pad.top);
          ctx.lineTo(this.hoverX, this.pad.top + ph);
          ctx.stroke();
          ctx.setLineDash([]);
        }
      } else {
        ctx.fillStyle = p.muted;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("Waiting for spectrum samples", this.pad.left + pw / 2, this.pad.top + ph / 2);
      }

      ctx.restore();
    }
  }

  class WaterfallChart extends BaseCanvasChart {
    constructor(canvas, tooltipEl, onTimeHover) {
      super(canvas, tooltipEl);
      this.pad = { left: 48, right: 64, top: 10, bottom: 24 };
      this._offscreen = document.createElement("canvas");
      this._offCtx = this._offscreen.getContext("2d");
      this._dbMin = -40;
      this._dbMax = 10;
      this.syncedTime = null;
      this.highlightFreq = null;
      this.highlightFlagged = false;
      this.onTimeHover = onTimeHover || null;
      this.canvas.addEventListener("pointerleave", () => {
        if (this.onTimeHover) this.onTimeHover(null);
      });
    }

    setSyncedTime(relSec) {
      this.syncedTime = relSec;
      this.render();
    }

    setHighlightFreq(freq, isFlagged) {
      this.highlightFreq = freq && freq > 0 ? Number(freq) : null;
      this.highlightFlagged = Boolean(isFlagged);
      this.render();
    }

    _onHover(hx, hy) {
      const stft = this.lastData;
      if (!stft || !stft.times || !stft.times.length || !stft.freqs.length) {
        this._hideTooltip();
        return;
      }
      const pw = this.width - this.pad.left - this.pad.right;
      const ph = this.height - this.pad.top - this.pad.bottom;
      if (hx < this.pad.left || hx > this.pad.left + pw || hy < this.pad.top || hy > this.pad.top + ph) {
        if (this.onTimeHover) this.onTimeHover(null);
        this._hideTooltip();
        return;
      }
      const fx = (hx - this.pad.left) / pw;
      const fy = 1.0 - (hy - this.pad.top) / ph;
      const tIdx = Math.min(stft.times.length - 1, Math.max(0, Math.floor(fx * stft.times.length)));
      const fIdx = Math.min(stft.freqs.length - 1, Math.max(0, Math.floor(fy * stft.freqs.length)));
      const db = stft.power_db[fIdx][tIdx];
      if (this.onTimeHover) this.onTimeHover(stft.times[tIdx]);
      this._showTooltip(hx, hy, `t=${stft.times[tIdx].toFixed(1)}s  f=${stft.freqs[fIdx].toFixed(2)} Hz  ${db.toFixed(1)} dB`);
    }

    render() {
      const ctx = this.ctx;
      const p = readPalette();
      const m = adaptiveAxisMetrics(this.width);
      this.pad.left = m.padLeft;
      const lut = isLightTheme() ? LUT_LIGHT : LUT_DARK;
      ctx.save();
      ctx.scale(this.dpr, this.dpr);
      fillPlotBackdrop(ctx, this.width, this.height, p);

      const pw = this.width - this.pad.left - this.pad.right;
      const ph = this.height - this.pad.top - this.pad.bottom;
      if (pw <= 16 || ph <= 16) {
        ctx.restore();
        return;
      }

      const stft = this.lastData;
      const hasMatrix = stft && stft.power_db && stft.power_db.length > 1 && stft.times && stft.times.length > 1;

      if (hasMatrix) {
        const nF = stft.power_db.length;
        const nT = stft.times.length;

        // Robust percentile range (avoid crushing color scale with -90dB silent bins)
        let lo = Infinity;
        let hi = -Infinity;
        for (let r = 0; r < nF; r++) {
          const row = stft.power_db[r];
          for (let c = 0; c < nT; c++) {
            const v = row[c];
            if (v > hi) hi = v;
            if (v < lo && v > -85) lo = v;
          }
        }
        if (!Number.isFinite(lo)) lo = -45;
        if (!Number.isFinite(hi)) hi = 5;
        if (hi <= -85) {
          this._dbMin = -80;
          this._dbMax = 0;
        } else {
          this._dbMax = Math.ceil(hi);
          this._dbMin = Math.max(-75, Math.min(this._dbMax - 18, Math.floor(lo)));
        }
        const span = Math.max(this._dbMax - this._dbMin, 1);

        this._offscreen.width = nT;
        this._offscreen.height = nF;
        const img = this._offCtx.createImageData(nT, nF);
        const data = img.data;
        for (let r = 0; r < nF; r++) {
          // Highest frequency at top
          const srcRow = stft.power_db[nF - 1 - r];
          for (let c = 0; c < nT; c++) {
            const norm = Math.max(0, Math.min(1, (srcRow[c] - this._dbMin) / span));
            const lutIdx = Math.round(norm * 255) * 3;
            const px = (r * nT + c) * 4;
            data[px] = lut[lutIdx];
            data[px + 1] = lut[lutIdx + 1];
            data[px + 2] = lut[lutIdx + 2];
            data[px + 3] = 255;
          }
        }
        this._offCtx.putImageData(img, 0, 0);
        ctx.imageSmoothingEnabled = true;
        ctx.drawImage(this._offscreen, this.pad.left, this.pad.top, pw, ph);
      } else {
        ctx.fillStyle = p.muted;
        ctx.font = `10px ${p.fontMono}`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("Accumulating STFT frames...", this.pad.left + pw / 2, this.pad.top + ph / 2);
      }

      // Border & Axes
      ctx.strokeStyle = p.gridMajor;
      ctx.strokeRect(this.pad.left + 0.5, this.pad.top + 0.5, pw, ph);
      ctx.font = `${m.fontSize}px ${p.fontMono}`;
      ctx.fillStyle = p.axis;

      const fMin = hasMatrix ? stft.freqs[0] : 0;
      const fMax = hasMatrix ? stft.freqs[stft.freqs.length - 1] : 5.0;
      for (let i = 0; i <= 4; i++) {
        const y = this.pad.top + (ph * i) / 4;
        const fv = fMax - ((fMax - fMin) * i) / 4;
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        ctx.fillText(`${fv.toFixed(1)}`, this.pad.left - 6, y);
      }

      const tMin = hasMatrix ? stft.times[0] : -60;
      const tMax = hasMatrix ? stft.times[stft.times.length - 1] : 0;
      const wfXTicks = this.width < 560 ? 4 : this.width > 1200 ? 8 : 6;
      for (let i = 0; i <= wfXTicks; i++) {
        const x = this.pad.left + (pw * i) / wfXTicks;
        const tv = tMin + ((tMax - tMin) * i) / wfXTicks;
        ctx.textAlign = i === 0 ? "left" : i === wfXTicks ? "right" : "center";
        ctx.textBaseline = "top";
        ctx.fillText(`${tv.toFixed(0)}s`, x, this.pad.top + ph + 6);
      }

      // Calibrated Colorbar Legend on right
      const barX = this.pad.left + pw + 12;
      const barW = 12;
      for (let y = 0; y < ph; y++) {
        const norm = 1.0 - y / Math.max(ph - 1, 1);
        const lutIdx = Math.round(norm * 255) * 3;
        ctx.fillStyle = `rgb(${lut[lutIdx]},${lut[lutIdx + 1]},${lut[lutIdx + 2]})`;
        ctx.fillRect(barX, this.pad.top + y, barW, 1.5);
      }
      ctx.strokeStyle = p.gridMajor;
      ctx.strokeRect(barX + 0.5, this.pad.top + 0.5, barW, ph);
      ctx.fillStyle = p.axis;
      ctx.textAlign = "left";
      ctx.textBaseline = "top";
      ctx.fillText(`${this._dbMax}`, barX + barW + 5, this.pad.top);
      ctx.textBaseline = "middle";
      ctx.fillText(`dB`, barX + barW + 5, this.pad.top + ph / 2);
      ctx.textBaseline = "bottom";
      ctx.fillText(`${this._dbMin}`, barX + barW + 5, this.pad.top + ph);

      // Highlighted flow dominant frequency band across STFT waterfall
      if (hasMatrix && this.highlightFreq && this.highlightFreq >= fMin && this.highlightFreq <= fMax) {
        const yCenter = this.pad.top + ph - ((this.highlightFreq - fMin) / Math.max(fMax - fMin, 1e-6)) * ph;
        const bandH = Math.max(8, ph * 0.06);
        ctx.save();
        ctx.fillStyle = this.highlightFlagged ? p.bandFlag : p.passband;
        ctx.fillRect(this.pad.left, Math.max(this.pad.top, yCenter - bandH / 2), pw, Math.min(bandH, ph));
        ctx.strokeStyle = this.highlightFlagged ? p.peak : p.primary;
        ctx.lineWidth = 1.25;
        ctx.setLineDash([5, 3]);
        ctx.beginPath();
        ctx.moveTo(this.pad.left, yCenter);
        ctx.lineTo(this.pad.left + pw, yCenter);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.restore();
      }

      // Hover or synchronized magnetic time crosshair
      if (hasMatrix && this.hoverX !== null && this.hoverY !== null) {
        if (
          this.hoverX >= this.pad.left &&
          this.hoverX <= this.pad.left + pw &&
          this.hoverY >= this.pad.top &&
          this.hoverY <= this.pad.top + ph
        ) {
          ctx.strokeStyle = p.primary;
          ctx.lineWidth = 1;
          ctx.setLineDash([2, 2]);
          ctx.beginPath();
          ctx.moveTo(this.hoverX, this.pad.top);
          ctx.lineTo(this.hoverX, this.pad.top + ph);
          ctx.moveTo(this.pad.left, this.hoverY);
          ctx.lineTo(this.pad.left + pw, this.hoverY);
          ctx.stroke();
          ctx.setLineDash([]);
        }
      } else if (hasMatrix && this.syncedTime !== null && this.syncedTime >= tMin && this.syncedTime <= tMax) {
        const fx = (this.syncedTime - tMin) / Math.max(tMax - tMin, 1e-6);
        const cx = this.pad.left + fx * pw;
        ctx.strokeStyle = p.primary;
        ctx.lineWidth = 1.1;
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(cx, this.pad.top);
        ctx.lineTo(cx, this.pad.top + ph);
        ctx.stroke();
        ctx.setLineDash([]);
        drawTimePill(ctx, cx, this.pad.top + 3, `t = ${this.syncedTime.toFixed(1)}s`, p);
      }

      ctx.restore();
    }
  }

  class AutocorrChart extends BaseCanvasChart {
    constructor(canvas) {
      super(canvas, null);
      this.pad = { left: 36, right: 10, top: 8, bottom: 28 };
      this.mode = "acf";
      this.cepstrumData = null;
    }

    setMode(mode) {
      this.mode = mode === "cepstrum" ? "cepstrum" : "acf";
      this.render();
    }

    setCepstrum(cepData) {
      this.cepstrumData = cepData;
      if (this.mode === "cepstrum") this.render();
    }

    _renderCepstrum(ctx, p, pw, ph) {
      const cep = this.cepstrumData;
      ctx.strokeStyle = p.grid;
      ctx.font = `9px ${p.fontMono}`;
      ctx.fillStyle = p.axis;

      if (!cep || !cep.quefrency_sec || cep.quefrency_sec.length < 4) {
        ctx.strokeStyle = p.gridMajor;
        ctx.strokeRect(this.pad.left + 0.5, this.pad.top + 0.5, pw, ph);
        ctx.fillStyle = p.muted;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("No cepstrum data", this.pad.left + pw / 2, this.pad.top + ph / 2);
        return;
      }

      const qs = cep.quefrency_sec;
      const vs = cep.values;
      let lo = Infinity;
      let hi = -Infinity;
      for (let i = 0; i < vs.length; i++) {
        if (vs[i] < lo) lo = vs[i];
        if (vs[i] > hi) hi = vs[i];
      }
      if (!Number.isFinite(lo) || !Number.isFinite(hi) || Math.abs(hi - lo) < 1e-6) {
        lo = -0.1;
        hi = 0.5;
      }
      const span = Math.max(hi - lo, 0.05);
      const yMin = lo - span * 0.1;
      const yMax = hi + span * 0.18;
      const maxQ = qs[qs.length - 1] || 12;

      const mapX = (q) => this.pad.left + (q / Math.max(maxQ, 0.1)) * pw;
      const mapY = (v) => this.pad.top + ph - ((v - yMin) / Math.max(yMax - yMin, 1e-6)) * ph;

      for (let i = 0; i <= 2; i++) {
        const tv = yMin + ((yMax - yMin) * i) / 2;
        const y = mapY(tv);
        ctx.beginPath();
        ctx.moveTo(this.pad.left, Math.round(y) + 0.5);
        ctx.lineTo(this.pad.left + pw, Math.round(y) + 0.5);
        ctx.stroke();
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        ctx.fillText(tv.toFixed(1), this.pad.left - 4, y);
      }

      ctx.strokeStyle = p.gridMajor;
      ctx.strokeRect(this.pad.left + 0.5, this.pad.top + 0.5, pw, ph);

      for (let i = 0; i <= 4; i++) {
        const qv = (maxQ * i) / 4;
        const x = mapX(qv);
        ctx.textAlign = i === 0 ? "left" : i === 4 ? "right" : "center";
        ctx.textBaseline = "top";
        ctx.fillText(`${qv.toFixed(0)}s`, x, this.pad.top + ph + 4);
      }

      if (yMin < 0 && yMax > 0) {
        ctx.strokeStyle = p.floor;
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(this.pad.left, mapY(0));
        ctx.lineTo(this.pad.left + pw, mapY(0));
        ctx.stroke();
        ctx.setLineDash([]);
      }

      // Power cepstrum curve in primary signal hue (205°)
      ctx.strokeStyle = p.primary;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      for (let i = 0; i < qs.length; i++) {
        const x = mapX(qs[i]);
        const y = mapY(vs[i]);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      // Dominant quefrency spike T0 highlighted in golden-angle harmonic hue (300°)
      if (cep.peak_period_sec > 0 && cep.peak_period_sec <= maxQ) {
        const px = mapX(cep.peak_period_sec);
        const py = mapY(Math.max(yMin, Math.min(yMax, cep.peak_val)));
        ctx.strokeStyle = p.peak;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.moveTo(px, this.pad.top + ph);
        ctx.lineTo(px, py);
        ctx.stroke();
        ctx.fillStyle = p.peak;
        ctx.beginPath();
        ctx.arc(px, py, 3.8, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = p.muted;
      ctx.font = `9px ${p.fontMono}`;
      ctx.textAlign = "center";
      ctx.textBaseline = "bottom";
      ctx.fillText("Quefrency (s)", this.pad.left + pw / 2, this.height - 2);
    }

    render() {
      const ctx = this.ctx;
      const p = readPalette();
      ctx.save();
      ctx.scale(this.dpr, this.dpr);
      fillPlotBackdrop(ctx, this.width, this.height, p);

      const pw = this.width - this.pad.left - this.pad.right;
      const ph = this.height - this.pad.top - this.pad.bottom;
      if (this.mode === "cepstrum") {
        this._renderCepstrum(ctx, p, pw, ph);
        ctx.restore();
        return;
      }
      const acf = this.lastData;

      const mapY = (v) => this.pad.top + ph - ((v - -0.35) / 1.45) * ph;

      // Grid
      ctx.strokeStyle = p.grid;
      ctx.font = `9px ${p.fontMono}`;
      ctx.fillStyle = p.axis;
      for (const tv of [0, 0.5, 1.0]) {
        const y = mapY(tv);
        ctx.beginPath();
        ctx.moveTo(this.pad.left, Math.round(y) + 0.5);
        ctx.lineTo(this.pad.left + pw, Math.round(y) + 0.5);
        ctx.stroke();
        ctx.textAlign = "right";
        ctx.textBaseline = "middle";
        ctx.fillText(tv.toFixed(1), this.pad.left - 4, y);
      }

      ctx.strokeStyle = p.gridMajor;
      ctx.strokeRect(this.pad.left + 0.5, this.pad.top + 0.5, pw, ph);

      if (acf && acf.lags && acf.lags.length >= 4) {
        const maxLag = acf.lags[acf.lags.length - 1] || 12;
        const mapX = (lag) => this.pad.left + (lag / Math.max(maxLag, 0.1)) * pw;

        for (let i = 0; i <= 4; i++) {
          const lv = (maxLag * i) / 4;
          const x = mapX(lv);
          ctx.textAlign = i === 0 ? "left" : i === 4 ? "right" : "center";
          ctx.textBaseline = "top";
          ctx.fillText(`${lv.toFixed(0)}s`, x, this.pad.top + ph + 4);
        }

        // Zero baseline
        ctx.strokeStyle = p.floor;
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(this.pad.left, mapY(0));
        ctx.lineTo(this.pad.left + pw, mapY(0));
        ctx.stroke();
        ctx.setLineDash([]);

        // ACF curve
        ctx.strokeStyle = p.secondary;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        for (let i = 0; i < acf.lags.length; i++) {
          const x = mapX(acf.lags[i]);
          const y = mapY(Math.max(-0.4, Math.min(1.05, acf.values[i])));
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();

        // Highlight secondary peak tau*
        if (acf.peak_lag > 0 && acf.peak_val > 0.05) {
          const px = mapX(acf.peak_lag);
          const py = mapY(acf.peak_val);
          ctx.fillStyle = p.peak;
          ctx.beginPath();
          ctx.arc(px, py, 3.5, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.fillStyle = p.muted;
        ctx.font = `9px ${p.fontMono}`;
        ctx.textAlign = "center";
        ctx.textBaseline = "bottom";
        ctx.fillText("Lag (s)", this.pad.left + pw / 2, this.height - 2);
      } else {
        ctx.fillStyle = p.muted;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("No lag data", this.pad.left + pw / 2, this.pad.top + ph / 2);
      }

      ctx.restore();
    }
  }

  class SparklineChart extends BaseCanvasChart {
    constructor(canvas) {
      super(canvas, null);
      this.pad = { top: 10, right: 10, bottom: 20, left: 32 };
      this.values = [];
    }

    setData(values) {
      this.values = Array.isArray(values) ? values : [];
      this.render();
    }

    render() {
      const ctx = this.ctx;
      const w = this.width;
      const h = this.height;
      const p = readPalette();
      const gradTop = cssVar("--spark-grad-top", "rgba(78, 215, 158, 0.24)");
      const gradBot = cssVar("--spark-grad-bot", "rgba(78, 215, 158, 0.01)");

      ctx.save();
      ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      fillPlotBackdrop(ctx, w, h, p);

      const pw = Math.max(24, w - this.pad.left - this.pad.right);
      const ph = Math.max(24, h - this.pad.top - this.pad.bottom);

      const vals = this.values;
      let maxV = 0;
      for (let i = 0; i < vals.length; i++) {
        if (vals[i] > maxV) maxV = vals[i];
      }
      maxV = Math.max(Math.ceil(maxV), 2);

      // Subtle horizontal gridlines + y-axis labels
      ctx.strokeStyle = p.grid;
      ctx.lineWidth = 1;
      ctx.fillStyle = p.axis;
      ctx.font = `10px ${p.fontMono}`;
      for (const frac of [0, 0.5, 1]) {
        const gy = Math.round(this.pad.top + ph * (1 - frac)) + 0.5;
        ctx.beginPath();
        ctx.moveTo(this.pad.left, gy);
        ctx.lineTo(this.pad.left + pw, gy);
        ctx.stroke();
        ctx.textAlign = "right";
        ctx.textBaseline = frac === 1 ? "top" : frac === 0 ? "bottom" : "middle";
        ctx.fillText((maxV * frac).toFixed(0), this.pad.left - 6, gy);
      }

      // Time axis labels (-30s, -15s, 0s)
      ctx.textBaseline = "top";
      ctx.textAlign = "left";
      ctx.fillText("-30s", this.pad.left, this.pad.top + ph + 5);
      ctx.textAlign = "center";
      ctx.fillText("-15s", this.pad.left + pw / 2, this.pad.top + ph + 5);
      ctx.textAlign = "right";
      ctx.fillText("0s", this.pad.left + pw, this.pad.top + ph + 5);

      if (vals.length >= 2) {
        const stepX = pw / (vals.length - 1);
        ctx.beginPath();
        ctx.moveTo(this.pad.left, this.pad.top + ph);
        for (let i = 0; i < vals.length; i++) {
          const x = this.pad.left + i * stepX;
          const y = this.pad.top + ph - (Math.max(0, vals[i]) / maxV) * ph;
          ctx.lineTo(x, y);
        }
        ctx.lineTo(this.pad.left + pw, this.pad.top + ph);
        ctx.closePath();

        const grad = ctx.createLinearGradient(0, this.pad.top, 0, this.pad.top + ph);
        grad.addColorStop(0, gradTop);
        grad.addColorStop(1, gradBot);
        ctx.fillStyle = grad;
        ctx.fill();

        ctx.beginPath();
        for (let i = 0; i < vals.length; i++) {
          const x = this.pad.left + i * stepX;
          const y = this.pad.top + ph - (Math.max(0, vals[i]) / maxV) * ph;
          if (i === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = p.primary;
        ctx.lineWidth = 1.6;
        ctx.stroke();
      } else {
        ctx.fillStyle = p.muted;
        ctx.font = `11px ${p.fontMono}`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("No signal samples", this.pad.left + pw / 2, this.pad.top + ph / 2);
      }

      ctx.restore();
    }
  }

  class DensityHistogramChart extends BaseCanvasChart {
    constructor(canvas) {
      super(canvas, null);
      this.pad = { top: 8, right: 8, bottom: 18, left: 8 };
      this.bins = [];
      this.cursorFrac = 0;
      this.durationSec = 60;
      this.loaded = false;
    }

    setData(bins, cursorFrac, durationSec, loaded) {
      this.bins = Array.isArray(bins) ? bins : [];
      this.cursorFrac = Math.max(0, Math.min(1, Number(cursorFrac) || 0));
      this.durationSec = Math.max(1, Number(durationSec) || 60);
      this.loaded = Boolean(loaded);
      this.render();
    }

    render() {
      const ctx = this.ctx;
      const w = this.width;
      const h = this.height;
      const p = readPalette();
      ctx.save();
      ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      fillPlotBackdrop(ctx, w, h, p);

      const pw = Math.max(40, w - this.pad.left - this.pad.right);
      const ph = Math.max(20, h - this.pad.top - this.pad.bottom);

      ctx.strokeStyle = p.grid;
      ctx.lineWidth = 1;
      const midY = Math.round(this.pad.top + ph * 0.5) + 0.5;
      ctx.beginPath();
      ctx.moveTo(this.pad.left, midY);
      ctx.lineTo(this.pad.left + pw, midY);
      ctx.stroke();

      if (!this.loaded || !this.bins.length) {
        ctx.fillStyle = p.muted;
        ctx.font = `11px ${p.fontMono}`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("Load a PCAP capture to render anomaly density", this.pad.left + pw / 2, this.pad.top + ph / 2);
        ctx.restore();
        return;
      }

      const n = this.bins.length;
      const gap = 2;
      const bw = Math.max(2, (pw - gap * (n - 1)) / n);
      for (let i = 0; i < n; i++) {
        const b = this.bins[i];
        const mag = Math.max(0.06, Math.min(1, Number(b.value) || 0));
        const bh = mag * ph;
        const x = this.pad.left + i * (bw + gap);
        const y = this.pad.top + ph - bh;
        ctx.fillStyle = b.severity === "critical" ? p.crit : b.severity === "warning" ? p.peak : p.primary;
        ctx.globalAlpha = b.severity === "normal" ? 0.52 : 0.85;
        ctx.fillRect(x, y, bw, bh);
      }
      ctx.globalAlpha = 1;

      const cx = this.pad.left + this.cursorFrac * pw;
      ctx.strokeStyle = p.text;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(cx, this.pad.top - 2);
      ctx.lineTo(cx, this.pad.top + ph + 2);
      ctx.stroke();

      ctx.fillStyle = p.axis;
      ctx.font = `10px ${p.fontMono}`;
      ctx.textBaseline = "top";
      ctx.textAlign = "left";
      ctx.fillText("0s", this.pad.left, this.pad.top + ph + 4);
      ctx.textAlign = "center";
      ctx.fillText(`${(this.durationSec / 2).toFixed(0)}s`, this.pad.left + pw / 2, this.pad.top + ph + 4);
      ctx.textAlign = "right";
      ctx.fillText(`${this.durationSec.toFixed(0)}s`, this.pad.left + pw, this.pad.top + ph + 4);

      ctx.restore();
    }
  }

  global.SpectralCharts = {
    WaveformChart,
    SpectrumChart,
    WaterfallChart,
    AutocorrChart,
    SparklineChart,
    DensityHistogramChart,
  };
})(window);
