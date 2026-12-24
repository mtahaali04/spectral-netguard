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
      bg: cssVar("--plot-bg", "#070b14"),
      bgGradTop: cssVar("--plot-bg-grad-top", "#0b1224"),
      bgGradBot: cssVar("--plot-bg-grad-bot", "#060911"),
      grid: cssVar("--plot-grid", "#142038"),
      gridMajor: cssVar("--plot-grid-major", "#22355c"),
      axis: cssVar("--plot-axis", "#8da6cc"),
      text: cssVar("--text-primary", "#f0f6fc"),
      muted: cssVar("--text-muted", "#849bc0"),
      raw: cssVar("--trace-raw", "#5a6f9c"),
      primary: cssVar("--trace-primary", "#8ceaef"),
      secondary: cssVar("--trace-secondary", "#5c7cfa"),
      peak: cssVar("--trace-peak", "#8ceaef"),
      floor: cssVar("--trace-floor", "#425982"),
      crit: cssVar("--trace-crit", "#fda4af"),
      areaTop: cssVar("--trace-area-top", "rgba(140, 234, 239, 0.24)"),
      areaBot: cssVar("--trace-area-bot", "rgba(46, 74, 209, 0.04)"),
      fontMono: cssVar("--font-mono", "Consolas, monospace"),
    };
  }

  function fillPlotBackdrop(ctx, w, h, p) {
    const bgGrad = ctx.createLinearGradient(0, 0, 0, h);
    bgGrad.addColorStop(0, p.bgGradTop);
    bgGrad.addColorStop(1, p.bgGradBot);
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, w, h);
  }

  function adaptiveAxisMetrics(width) {
    if (width < 380) return { fontSize: 9, xTicks: 4, yTicks: 3, padLeft: 42 };
    if (width > 740) return { fontSize: 11, xTicks: 7, yTicks: 4, padLeft: 52 };
    return { fontSize: 10, xTicks: 5, yTicks: 4, padLeft: 48 };
  }

  // Perceptually graded LUT matching each theme's exact palette
  // Dark:  Black (#090D16) -> Ultramarine (#2E4AD1) -> Aqua (#8CEAEF) -> Ice
  // Light: White (#FFFFFF) -> Butter (#F7D37B) -> Raspberry (#CF386D) -> Eggplant (#3D1C4F)
  function buildThermalLut(lightMode) {
    const stopsDark = [
      [0.0, [9, 13, 22]],
      [0.24, [27, 44, 122]],
      [0.48, [46, 74, 209]],
      [0.72, [69, 182, 232]],
      [0.88, [140, 234, 239]],
      [1.0, [239, 253, 254]],
    ];
    const stopsLight = [
      [0.0, [255, 255, 255]],
      [0.22, [251, 240, 207]],
      [0.44, [247, 211, 123]],
      [0.66, [228, 125, 114]],
      [0.84, [207, 56, 109]],
      [1.0, [61, 28, 79]],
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

      this._resizeObserver = new ResizeObserver(() => {
        this._syncSize();
        this.render();
      });
      if (this.canvas.parentElement) {
        this._resizeObserver.observe(this.canvas.parentElement);
      }
      window.addEventListener("resize", () => {
        this._syncSize();
        this.render();
      });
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
      if (!parent) return;
      const w = Math.max(120, Math.floor(parent.clientWidth));
      const h = Math.max(80, Math.floor(parent.clientHeight));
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

  class WaveformChart extends BaseCanvasChart {
    constructor(canvas, tooltipEl) {
      super(canvas, tooltipEl);
      this.zoom = 1.0; // 1.0 = full window, 2.0 = last half, etc.
      this.pad = { left: 48, right: 14, top: 12, bottom: 26 };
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

        // Hover crosshair
        if (this.hoverX !== null && this.hoverX >= this.pad.left && this.hoverX <= this.pad.left + pw) {
          const frac = (this.hoverX - this.pad.left) / pw;
          const idx = Math.min(sl.times.length - 1, Math.max(0, Math.round(frac * (sl.times.length - 1))));
          const cx = mapX(idx);
          const cy = mapY(sl.filtered[idx]);
          ctx.strokeStyle = p.axis;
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

      this.canvas.style.cursor = "crosshair";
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

    _onHover(hx, hy) {
      const ser = this._activeSeries();
      const pw = this.width - this.pad.left - this.pad.right;
      if (!ser.freqs.length || hx < this.pad.left || hx > this.pad.left + pw) {
        this._hideTooltip();
        return;
      }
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
          yMax = Math.max(0.5, Math.min(1.05, hi * 1.18));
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

        // Gradient area fill matching theme palette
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
        const areaGrad = ctx.createLinearGradient(0, this.pad.top, 0, this.pad.top + ph);
        areaGrad.addColorStop(0, p.areaTop);
        areaGrad.addColorStop(1, p.areaBot);
        ctx.fillStyle = areaGrad;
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
            const alignRight = px > this.pad.left + pw * 0.74;
            const lx = alignRight ? px - 6 - tw : px + 6;
            let ly = Math.max(this.pad.top + 11, py - 4);
            const overlaps = placedLabels.some(
              (b) => !(lx + tw + 6 < b.x1 || lx - 6 > b.x2 || ly < b.y1 - 13 || ly - 13 > b.y2)
            );
            if (overlaps) {
              // Nudge downward below the marker if room, else skip crowded secondary text
              const altY = Math.min(this.pad.top + ph - 4, py + 15);
              const altOverlaps = placedLabels.some(
                (b) => !(lx + tw + 6 < b.x1 || lx - 6 > b.x2 || altY < b.y1 - 13 || altY - 13 > b.y2)
              );
              if (altOverlaps) return;
              ly = altY;
            }
            placedLabels.push({ x1: lx, x2: lx + tw, y1: ly - 11, y2: ly });
            ctx.fillStyle = idx === 0 ? p.peak : p.text;
            ctx.textAlign = "left";
            ctx.textBaseline = "bottom";
            ctx.fillText(label, lx, ly);
          }
        });

        // Hover crosshair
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
    constructor(canvas, tooltipEl) {
      super(canvas, tooltipEl);
      this.pad = { left: 48, right: 64, top: 10, bottom: 24 };
      this._offscreen = document.createElement("canvas");
      this._offCtx = this._offscreen.getContext("2d");
      this._dbMin = -40;
      this._dbMax = 10;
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
        this._hideTooltip();
        return;
      }
      const fx = (hx - this.pad.left) / pw;
      const fy = 1.0 - (hy - this.pad.top) / ph;
      const tIdx = Math.min(stft.times.length - 1, Math.max(0, Math.floor(fx * stft.times.length)));
      const fIdx = Math.min(stft.freqs.length - 1, Math.max(0, Math.floor(fy * stft.freqs.length)));
      const db = stft.power_db[fIdx][tIdx];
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
        this._dbMax = Math.ceil(hi);
        this._dbMin = Math.max(-75, Math.min(this._dbMax - 18, Math.floor(lo)));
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

      // Hover Crosshair
      if (hasMatrix && this.hoverX !== null && this.hoverY !== null) {
        if (
          this.hoverX >= this.pad.left &&
          this.hoverX <= this.pad.left + pw &&
          this.hoverY >= this.pad.top &&
          this.hoverY <= this.pad.top + ph
        ) {
          ctx.strokeStyle = isLightTheme() ? "rgba(17,22,29,0.5)" : "rgba(255,255,255,0.5)";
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
      }

      ctx.restore();
    }
  }

  class AutocorrChart extends BaseCanvasChart {
    constructor(canvas) {
      super(canvas, null);
      this.pad = { left: 36, right: 10, top: 8, bottom: 22 };
    }

    render() {
      const ctx = this.ctx;
      const p = readPalette();
      ctx.save();
      ctx.scale(this.dpr, this.dpr);
      fillPlotBackdrop(ctx, this.width, this.height, p);

      const pw = this.width - this.pad.left - this.pad.right;
      const ph = this.height - this.pad.top - this.pad.bottom;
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
      } else {
        ctx.fillStyle = p.muted;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("No lag data", this.pad.left + pw / 2, this.pad.top + ph / 2);
      }

      ctx.restore();
    }
  }

  global.SpectralCharts = {
    WaveformChart,
    SpectrumChart,
    WaterfallChart,
    AutocorrChart,
  };
})(window);
