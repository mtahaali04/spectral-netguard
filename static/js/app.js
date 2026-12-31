/* Spectral NetGuard — Reactive Store, rAF-Coalesced SocketIO Client & Bencho Micro-Interactions */

(function () {
  "use strict";

  const prefersReducedMotion = () =>
    Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  const state = {
    mode: "sim",
    paused: false,
    selectedFlowId: null,
    peakFilterFreq: null,
    flowStatusFilter: "all",
    flowSearch: "",
    clusterFilterId: null,
    latestFrame: null,
    dspSynced: false,
    wsConnected: false,
    ws: null,
    reconnectTimer: null,
    pollTimer: null,
    reconnectAttempts: 0,
    lastBlockedSig: "",
    lastAuditSig: "",
    lastClusterSig: "",
    lastAlertSig: "",
    alertsSeeded: false,
    seenAlertIds: new Set(),
    flashAlertIds: new Set(),
    flashFlowIds: new Set(),
    pendingFrame: null,
    rafId: 0,
    latchArmed: false,
    latchArmTimer: null,
    latchPending: false,
    lagViewMode: "acf",
    lastCepstrum: null,
    lastAutocorr: null,
  };

  const $ = (id) => document.getElementById(id);
  const dom = {
    modeGroup: document.querySelector('[data-seg-group="mode"]'),
    windowScaleGroup: document.querySelector('[data-seg-group="windowScale"]'),
    lagViewGroup: document.querySelector('[data-seg-group="lagView"]'),
    simControls: $("simControls"),
    simStatusMeta: $("simStatusMeta"),
    scenarioSelect: $("scenarioSelect"),
    scenarioDropdown: $("scenarioDropdown"),
    simToggleBtn: $("simToggleBtn"),
    c2ShiftBtn: $("c2ShiftBtn"),
    testContainBtn: $("testContainBtn"),
    walkthroughBtn: $("walkthroughBtn"),
    pcapEnterBtn: $("pcapEnterBtn"),
    pcapBar: $("pcapBar"),
    liveBar: $("liveBar"),
    liveStatusText: $("liveStatusText"),
    liveIfaceSelect: $("liveIfaceSelect"),
    liveRestartBtn: $("liveRestartBtn"),
    connPill: $("connPill"),
    connLabel: $("connLabel"),
    streamPauseBtn: $("streamPauseBtn"),
    streamPauseLabel: $("streamPauseLabel"),
    themeToggleBtn: $("themeToggleBtn"),
    themeIconSun: $("themeIconSun"),
    themeIconMoon: $("themeIconMoon"),
    // KPIs
    kpiPacketRate: $("kpiPacketRate"),
    kpiByteRate: $("kpiByteRate"),
    kpiActiveFlows: $("kpiActiveFlows"),
    kpiTotalPkts: $("kpiTotalPkts"),
    kpiMaxPScore: $("kpiMaxPScore"),
    kpiBeaconSummary: $("kpiBeaconSummary"),
    kpiPScoreCell: $("kpiPScoreCell"),
    kpiEntropy: $("kpiEntropy"),
    kpiDomFreq: $("kpiDomFreq"),
    kpiSynRatio: $("kpiSynRatio"),
    kpiSynDetail: $("kpiSynDetail"),
    kpiSynCell: $("kpiSynCell"),
    // Meters
    sevSegOk: $("sevSegOk"),
    sevSegWarn: $("sevSegWarn"),
    sevSegCrit: $("sevSegCrit"),
    severityReadout: $("severityReadout"),
    bandSegLow: $("bandSegLow"),
    bandSegMid: $("bandSegMid"),
    bandSegHigh: $("bandSegHigh"),
    bandReadout: $("bandReadout"),
    // Sync bar & chart metas
    syncStrip: $("syncStrip"),
    syncFlowTag: $("syncFlowTag"),
    syncPeakTag: $("syncPeakTag"),
    clearPeakBtn: $("clearPeakBtn"),
    resetScopeBtn: $("resetScopeBtn"),
    waveformMeta: $("waveformMeta"),
    spectrumMeta: $("spectrumMeta"),
    waterfallMeta: $("waterfallMeta"),
    c2Indicator: $("c2Indicator"),
    acfPeakLabel: $("acfPeakLabel"),
    factorScopeLabel: $("factorScopeLabel"),
    factorList: $("factorList"),
    // Flow matrix
    filterTabs: Array.from(document.querySelectorAll(".tab-chip[data-filter]")),
    flowSearch: $("flowSearch"),
    flowCountLabel: $("flowCountLabel"),
    flowTableBody: $("flowTableBody"),
    // Containment & Safety Latch
    blockModeHint: $("blockModeHint"),
    manualBlockForm: $("manualBlockForm"),
    blockIpInput: $("blockIpInput"),
    manualBlockSubmitBtn: $("manualBlockSubmitBtn"),
    liveSafetyLatchWrap: $("liveSafetyLatchWrap"),
    safetyLatch: $("safetyLatch"),
    safetyLatchFill: $("safetyLatchFill"),
    safetyLatchLabel: $("safetyLatchLabel"),
    safetyLatchThumb: $("safetyLatchThumb"),
    safetyLatchHint: $("safetyLatchHint"),
    blockError: $("blockError"),
    // Clusters & Alerts
    clusterCount: $("clusterCount"),
    clusterList: $("clusterList"),
    alertCount: $("alertCount"),
    alertList: $("alertList"),
    toastContainer: $("toastContainer"),
  };

  /* -------------------------------------------------------------------
   * Bencho-Style Rolling Tabular KPI Counter (rAF-coalesced)
   * ------------------------------------------------------------------- */
  class RollingNumber {
    constructor(el, decimals = 1, formatFn = null) {
      this.el = el;
      this.decimals = decimals;
      this.formatFn = formatFn;
      this.current = 0;
      this.start = 0;
      this.target = 0;
      this.startTime = 0;
      this.duration = 210;
      this.raf = 0;
    }

    _write(val) {
      if (!this.el) return;
      this.el.textContent = this.formatFn ? this.formatFn(val) : val.toFixed(this.decimals);
    }

    set(next) {
      const target = Number.isFinite(Number(next)) ? Number(next) : 0;
      if (prefersReducedMotion() || Math.abs(target - this.current) < 1e-4) {
        if (this.raf) window.cancelAnimationFrame(this.raf);
        this.raf = 0;
        this.current = target;
        this.target = target;
        this._write(target);
        return;
      }
      if (Math.abs(target - this.target) < 1e-4 && this.raf) return;
      this.start = this.current;
      this.target = target;
      this.startTime = performance.now();
      if (!this.raf) {
        const tick = (now) => {
          const t = Math.min(1, (now - this.startTime) / this.duration);
          const eased = 1 - Math.pow(1 - t, 3);
          this.current = this.start + (this.target - this.start) * eased;
          this._write(this.current);
          if (t < 1) {
            this.raf = window.requestAnimationFrame(tick);
          } else {
            this.raf = 0;
            this.current = this.target;
            this._write(this.target);
          }
        };
        this.raf = window.requestAnimationFrame(tick);
      }
    }
  }

  const counters = {
    packetRate: new RollingNumber(dom.kpiPacketRate, 1),
    activeFlows: new RollingNumber(dom.kpiActiveFlows, 0, (v) => String(Math.round(v))),
    maxPScore: new RollingNumber(dom.kpiMaxPScore, 1),
    entropy: new RollingNumber(dom.kpiEntropy, 2),
    synRatio: new RollingNumber(dom.kpiSynRatio, 1),
  };

  function toast(message, kind = "info") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    dom.toastContainer.appendChild(el);
    window.setTimeout(() => el.remove(), 3400);
  }

  async function apiGet(url) {
    const res = await fetch(url);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  async function apiPost(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bps) {
    if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
    if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
    return `${Math.round(bps)} B/s`;
  }

  function formatTime(unixSec) {
    const d = new Date(unixSec * 1000);
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function requiresSafetyLatch() {
    const dryRun = state.latestFrame && state.latestFrame.containment ? state.latestFrame.containment.dry_run : true;
    return state.mode === "live" || !dryRun;
  }

  // Charts with synchronized magnetic crosshair (Waveform <-> Waterfall)
  let waveChart;
  let waterfallChart;
  waveChart = new window.SpectralCharts.WaveformChart(
    $("waveformCanvas"),
    $("waveformTooltip"),
    (relSec) => { if (waterfallChart) waterfallChart.setSyncedTime(relSec); }
  );
  const specChart = new window.SpectralCharts.SpectrumChart(
    $("spectrumCanvas"),
    $("spectrumTooltip"),
    (clickedFreq) => {
      state.peakFilterFreq = clickedFreq;
      renderSyncStrip();
      if (state.latestFrame) renderFlows(state.latestFrame.flows);
      toast(`Highlighting flows near ${clickedFreq.toFixed(2)} Hz (±0.09 Hz).`, "info");
    }
  );
  waterfallChart = new window.SpectralCharts.WaterfallChart(
    $("waterfallCanvas"),
    $("waterfallTooltip"),
    (relSec) => { if (waveChart) waveChart.setSyncedTime(relSec); }
  );
  const acfChart = new window.SpectralCharts.AutocorrChart($("acfCanvas"));

  $("waveZoomIn").addEventListener("click", () => waveChart.zoomIn());
  $("waveZoomOut").addEventListener("click", () => waveChart.zoomOut());
  $("waveReset").addEventListener("click", () => waveChart.resetZoom());

  let workspace;
  let tour;

  // Theme Toggle (live chart re-theming without page reload)
  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("netguard-theme", next);
    dom.themeIconSun.classList.toggle("hidden", next === "light");
    dom.themeIconMoon.classList.toggle("hidden", next === "dark");
    waveChart.render();
    specChart.render();
    waterfallChart.render();
    acfChart.render();
    if (workspace && workspace.sparkChart) workspace.sparkChart.render();
    if (workspace && workspace.densityChart) workspace.densityChart.render();
    modeSeg.reposition();
    windowScaleSeg.reposition();
    lagViewSeg.reposition();
    if (workspace) workspace.reposition();
    lab.repositionAll();
  }

  // Inline 60s | 300s Window Scale Segmented Pill (STFT Header)
  const windowScaleSeg = window.SpectralUI.createSegmentedController(dom.windowScaleGroup, (btn) => {
    const winSec = Number(btn.dataset.window) || 60;
    lab.submitDsp({ window_sec: winSec });
    toast(`Analysis window set to ${winSec}s (${winSec >= 240 ? "Macro" : "Micro"}).`, "info");
  });

  function updateLagHeaderLabel() {
    if (state.lagViewMode === "cepstrum") {
      const c = state.lastCepstrum;
      dom.acfPeakLabel.textContent = c && c.peak_period_sec > 0
        ? `T0 = ${c.peak_period_sec.toFixed(2)}s (${c.peak_freq_hz.toFixed(2)} Hz)`
        : "T0 = —";
    } else {
      const a = state.lastAutocorr;
      dom.acfPeakLabel.textContent = a
        ? `τ* = ${a.peak_lag.toFixed(2)}s (${a.peak_val.toFixed(2)})`
        : "τ* = 0.00s (0.00)";
    }
  }

  // Inline ACF | Cepstrum Segmented Toggle (bottom-right dock card)
  const lagViewSeg = window.SpectralUI.createSegmentedController(dom.lagViewGroup, (btn) => {
    state.lagViewMode = btn.dataset.lagview === "cepstrum" ? "cepstrum" : "acf";
    acfChart.setMode(state.lagViewMode);
    updateLagHeaderLabel();
  });

  // BoardUI Mode Segmented Control & Scenario Status-Dot Dropdown
  const modeSeg = window.SpectralUI.createSegmentedController(dom.modeGroup, async (btn) => {
    const mode = btn.dataset.mode;
    try {
      state.selectedFlowId = null;
      state.peakFilterFreq = null;
      state.clusterFilterId = null;
      await apiPost("/api/mode", { mode });
      await fetchSnapshot();
      toast(`Switched to ${mode.toUpperCase()} mode.`, "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  const scenarioDropdown = window.SpectralUI.initBoardDropdown(dom.scenarioDropdown, dom.scenarioSelect);

  const lab = window.SpectralLab.initLab({
    apiPost,
    toast,
    onFilterPreview: (previewCfg) => {
      specChart.setFilterPreview(previewCfg);
    },
    onDspApplied: (res) => {
      if (res.dsp_config) {
        windowScaleSeg.sync((b) => Number(b.dataset.window) === Number(res.dsp_config.window_sec));
      }
      if (res.analysis && state.latestFrame) {
        state.latestFrame.analysis = res.analysis;
        state.latestFrame.dsp_config = res.dsp_config;
        renderAnalysis(res.analysis, res.dsp_config);
        renderMeters(state.latestFrame);
      } else {
        fetchSnapshot();
      }
    },
    onPcapUpdated: (data) => {
      if (data.frame) scheduleFrame(data.frame);
    },
  });

  workspace = window.SpectralWorkspace.init({
    apiGet,
    apiPost,
    toast,
    escapeHtml,
    formatTime,
    formatBytes,
    selectFlow,
    fetchSnapshot,
    requiresSafetyLatch,
    armLatchForIp,
    uploadPcapFile: (file) => lab.uploadPcapFile(file),
    loadDemoPcap: () => lab.loadDemoPcap(),
    getState: () => state,
    onViewShown: (viewName) => {
      if (state.latestFrame) {
        const showSim = state.latestFrame.mode === "sim" && viewName !== "pcap";
        dom.simControls.classList.toggle("hidden", !showSim);
      }
      modeSeg.reposition();
      windowScaleSeg.reposition();
      lagViewSeg.reposition();
      lab.repositionAll();
      if (viewName === "lab") {
        [waveChart, specChart, waterfallChart, acfChart].forEach((c) => {
          c._scheduleResize();
        });
      }
    },
    onLayoutChanged: () => {
      [waveChart, specChart, waterfallChart, acfChart].forEach((c) => c._scheduleResize());
      if (workspace && workspace.sparkChart) workspace.sparkChart._scheduleResize();
      if (workspace && workspace.densityChart) workspace.densityChart._scheduleResize();
    },
  });

  window.addEventListener("hashchange", () => {
    const h = (window.location.hash || "").replace("#", "");
    if (h) workspace.switchView(h);
  });

  tour = window.SpectralTour.init({ switchView: workspace.switchView });

  if (dom.walkthroughBtn) {
    dom.walkthroughBtn.addEventListener("click", () => tour.start());
  }
  if (dom.testContainBtn) {
    dom.testContainBtn.addEventListener("click", () => workspace.runTest());
  }
  if (dom.pcapEnterBtn) {
    dom.pcapEnterBtn.addEventListener("click", () => {
      const btn = document.getElementById("modePcapBtn");
      if (btn) btn.click();
    });
  }

  applyTheme(localStorage.getItem("netguard-theme") || "dark");
  dom.themeToggleBtn.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  function updateConnIndicator() {
    dom.connPill.classList.remove("live", "paused", "offline");
    if (state.paused) {
      dom.connPill.classList.add("paused");
      dom.connLabel.textContent = "Paused";
    } else if (state.wsConnected) {
      dom.connPill.classList.add("live");
      dom.connLabel.textContent = "Stream";
    } else {
      dom.connPill.classList.add("paused");
      dom.connLabel.textContent = "HTTP Poll";
    }
  }

  // Rendering Functions
  function renderModeUI(frame) {
    state.mode = frame.mode;
    modeSeg.sync((b) => b.dataset.mode === frame.mode);
    const onPcapView = workspace && workspace.currentView() === "pcap";
    dom.simControls.classList.toggle("hidden", frame.mode !== "sim" || onPcapView);
    dom.pcapBar.classList.toggle("hidden", frame.mode !== "pcap");
    dom.liveBar.classList.toggle("hidden", frame.mode !== "live");

    if (frame.sim) {
      dom.simToggleBtn.textContent = frame.sim.running ? "Stop Sim" : "Start Sim";
      dom.simToggleBtn.classList.toggle("btn-primary", !frame.sim.running);
      dom.scenarioSelect.value = frame.sim.scenario || "combined";
      scenarioDropdown.sync();
      const modeTag = frame.sim.c2_shifted ? "Shifted" : "Base";
      const simText = frame.mode === "sim" && (frame.sim.scenario === "c2_beacon" || frame.sim.scenario === "combined")
        ? `C2 Sim (${modeTag}): ${frame.sim.c2_interval_sec.toFixed(1)}s (${frame.sim.c2_freq_hz.toFixed(2)} Hz, ±${frame.sim.c2_jitter_pct}% jitter)`
        : `Mode: ${frame.mode.toUpperCase()}`;
      dom.c2Indicator.textContent = simText;
      if (dom.simStatusMeta) dom.simStatusMeta.textContent = simText;
    }

    if (frame.pcap) {
      lab.syncPcapState(frame.pcap);
      if (frame.mode === "pcap") lab.syncPcapTicks(frame);
    }

    if (frame.live) {
      if (!frame.live.available) {
        dom.liveStatusText.textContent = frame.live.error || "Scapy unavailable — live NIC stream requires scapy + Npcap/root.";
        dom.liveIfaceSelect.classList.add("hidden");
      } else {
        dom.liveStatusText.textContent = frame.live.running
          ? `Sniffing ${frame.live.interface || "default interface"} — seeking disabled`
          : (frame.live.error || "Ready for live NIC capture — seeking disabled");
        if (frame.live.interfaces && frame.live.interfaces.length) {
          dom.liveIfaceSelect.classList.remove("hidden");
          const curVal = dom.liveIfaceSelect.value;
          dom.liveIfaceSelect.innerHTML = frame.live.interfaces
            .map((ifc) => `<option value="${escapeHtml(ifc)}">${escapeHtml(ifc)}</option>`)
            .join("");
          if (curVal) dom.liveIfaceSelect.value = curVal;
        }
      }
    }
    updateConnIndicator();
  }

  function renderKPIs(k) {
    counters.packetRate.set(k.packet_rate);
    dom.kpiByteRate.textContent = formatBytes(k.byte_rate);
    counters.activeFlows.set(k.active_flows);
    dom.kpiTotalPkts.textContent = `${k.total_packets.toLocaleString()} pkts captured`;

    counters.maxPScore.set(k.max_p_score);
    dom.kpiPScoreCell.classList.toggle("crit", k.max_p_score >= 68);
    dom.kpiPScoreCell.classList.toggle("warn", k.max_p_score >= 50 && k.max_p_score < 68);
    dom.kpiBeaconSummary.textContent = k.beacon_count > 0
      ? `${k.beacon_count} beacon${k.beacon_count > 1 ? "s" : ""} detected`
      : "No beacons flagged";

    counters.entropy.set(k.spectral_entropy);
    dom.kpiDomFreq.textContent = `f0 = ${k.dominant_freq.toFixed(2)} Hz (T=${k.dominant_period_sec.toFixed(1)}s)`;

    counters.synRatio.set(k.syn_ack_ratio);
    dom.kpiSynCell.classList.toggle("crit", k.flood_count > 0 || k.syn_ack_ratio >= 4.0);
    dom.kpiSynDetail.textContent = k.flood_count > 0
      ? `${k.flood_count} SYN flood · ${k.syn_only} SYN`
      : `${k.syn_only} SYN-only`;
  }

  function renderMeters(frame) {
    const flows = frame.flows || [];
    let ok = 0;
    let warn = 0;
    let crit = 0;
    for (const f of flows) {
      if (f.severity === "critical") crit++;
      else if (f.severity === "warning") warn++;
      else ok++;
    }
    const tot = Math.max(1, ok + warn + crit);
    dom.sevSegOk.style.width = `${((ok / tot) * 100).toFixed(1)}%`;
    dom.sevSegWarn.style.width = `${((warn / tot) * 100).toFixed(1)}%`;
    dom.sevSegCrit.style.width = `${((crit / tot) * 100).toFixed(1)}%`;
    dom.severityReadout.innerHTML =
      `<span><span class="meter-dot ok"></span>${ok}</span>` +
      `<span><span class="meter-dot warn"></span>${warn}</span>` +
      `<span><span class="meter-dot crit"></span>${crit}</span>`;

    // Real spectral energy distribution computed from Welch PSD linear power (excluding DC)
    const welch = frame.analysis && frame.analysis.dsp && frame.analysis.dsp.welch;
    let eLow = 0;
    let eMid = 0;
    let eHigh = 0;
    if (welch && welch.freqs && welch.psd) {
      for (let i = 1; i < welch.freqs.length; i++) {
        const f = welch.freqs[i];
        const p = Math.max(0, Number(welch.psd[i]) || 0);
        if (f < 0.5) eLow += p;
        else if (f < 2.0) eMid += p;
        else eHigh += p;
      }
    }
    const eTot = eLow + eMid + eHigh;
    const pLow = eTot > 0 ? Math.round((eLow / eTot) * 100) : 0;
    const pMid = eTot > 0 ? Math.round((eMid / eTot) * 100) : 0;
    const pHigh = eTot > 0 ? Math.max(0, 100 - pLow - pMid) : 0;
    dom.bandSegLow.style.width = `${pLow}%`;
    dom.bandSegMid.style.width = `${pMid}%`;
    dom.bandSegHigh.style.width = `${pHigh}%`;
    dom.bandReadout.innerHTML =
      `<span><span class="meter-dot low"></span>L ${pLow}%</span>` +
      `<span><span class="meter-dot mid"></span>M ${pMid}%</span>` +
      `<span><span class="meter-dot high"></span>H ${pHigh}%</span>`;
  }

  function renderSyncStrip() {
    const hasFlow = Boolean(state.selectedFlowId);
    const hasPeak = state.peakFilterFreq !== null;
    dom.syncStrip.classList.toggle("hidden", !hasFlow && !hasPeak);
    dom.clearPeakBtn.classList.toggle("hidden", !hasPeak);
    dom.resetScopeBtn.classList.toggle("hidden", !hasFlow && !hasPeak);
    dom.syncFlowTag.innerHTML = hasFlow
      ? `<span class="badge badge-info">Inspecting</span> <span class="mono">${escapeHtml(state.selectedFlowId.replace("->", " → "))}</span>`
      : "";
    dom.syncPeakTag.innerHTML = hasPeak
      ? `<span class="badge badge-warning">Peak Match</span> <span class="mono">${state.peakFilterFreq.toFixed(2)} Hz ±0.09</span>`
      : "";
  }

  function renderAnalysis(analysis, dspCfg) {
    if (!analysis || !analysis.dsp) return;
    const dsp = analysis.dsp;
    const scopeLabel = analysis.scope === "flow" ? analysis.label : "Aggregate";
    const filtTag = dspCfg && dspCfg.filter_type !== "none" ? ` · ${dspCfg.filter_type} O${dspCfg.filter_order}` : "";
    const metaText = `${scopeLabel} · ${dsp.fs} Hz${filtTag}`;
    dom.waveformMeta.textContent = metaText;
    dom.waveformMeta.title = metaText;

    const methodMap = { welch: "Welch PSD", fft: "Raw FFT", lomb_scargle: "Lomb-Scargle" };
    const mName = methodMap[dsp.active_method] || "Welch PSD";
    dom.spectrumMeta.textContent = `${mName} · f0=${dsp.dominant_freq.toFixed(2)} Hz · click peak`;
    dom.waterfallMeta.textContent = `STFT · ${dsp.window_sec}s window · dB/Hz`;

    waveChart.setData({
      times: dsp.times,
      raw: dsp.raw,
      filtered: dsp.filtered,
      metric: dspCfg ? dspCfg.signal_metric : "count",
    });
    specChart.setData(dsp);
    waterfallChart.setData(dsp.stft);
    state.lastAutocorr = dsp.autocorr || null;
    state.lastCepstrum = dsp.cepstrum || null;
    acfChart.setCepstrum(state.lastCepstrum);
    acfChart.setData(state.lastAutocorr);
    updateLagHeaderLabel();

    if (dspCfg) {
      windowScaleSeg.sync((b) => Number(b.dataset.window) === Number(dspCfg.window_sec));
    }

    // Highlight selected flow's dominant frequency band & harmonic comb across Spectrum + Waterfall
    if (analysis.scope === "flow" && analysis.score) {
      const flagged = analysis.score.severity === "critical" || analysis.score.severity === "warning";
      specChart.setSelectedFlowFreq(dsp.dominant_freq, flagged);
      waterfallChart.setHighlightFreq(dsp.dominant_freq, flagged);
    } else {
      specChart.setSelectedFlowFreq(null, false);
      waterfallChart.setHighlightFreq(null, false);
    }

    let factorSource = null;
    let factorLabel = "Peak Flow";
    if (analysis.scope === "flow" && analysis.score && analysis.score.factors) {
      factorSource = analysis.score;
      factorLabel = `P=${analysis.score.p_score.toFixed(1)}`;
    } else if (state.latestFrame && Array.isArray(state.latestFrame.flows) && state.latestFrame.flows.length) {
      const topFlow = state.latestFrame.flows.reduce((best, cur) => (
        !best || (cur.p_score || 0) > (best.p_score || 0) ? cur : best
      ), null);
      if (topFlow && topFlow.factors) {
        factorSource = topFlow;
        factorLabel = `Peak · ${topFlow.src_ip}`;
      }
    }
    dom.factorScopeLabel.textContent = factorLabel;
    if (factorSource && factorSource.factors) {
      const f = factorSource.factors;
      const items = [
        ["IAT Regularity", f.iat_regularity || 0, `${(f.iat_regularity || 0).toFixed(0)}%`],
        ["Prominence", f.prominence || 0, `Z=${(f.rayleigh_z || 0).toFixed(1)}`],
        ["Env. Entropy", f.entropy || 0, `H=${(f.env_entropy || 0).toFixed(2)}`],
        ["ACF Secondary", f.autocorr || 0, `${(f.autocorr || 0).toFixed(0)}%`],
      ];
      dom.factorList.innerHTML = items
        .map(
          ([lbl, pct, valText]) => `
            <div class="factor-item">
              <span class="factor-label">${escapeHtml(lbl)}</span>
              <div class="factor-track"><div class="factor-fill" style="width:${Math.max(0, Math.min(100, pct))}%"></div></div>
              <span class="factor-val mono">${escapeHtml(valText)}</span>
            </div>`
        )
        .join("");
    } else {
      dom.factorList.innerHTML = ["IAT Regularity", "Prominence", "Env. Entropy", "ACF Secondary"]
        .map(
          (lbl) => `
            <div class="factor-item">
              <span class="factor-label">${escapeHtml(lbl)}</span>
              <div class="factor-track"><div class="factor-fill" style="width:0%"></div></div>
              <span class="factor-val mono">0%</span>
            </div>`
        )
        .join("");
    }
  }

  function renderFlows(flows) {
    const q = state.flowSearch.trim().toLowerCase();
    const filtered = (flows || []).filter((f) => {
      if (state.flowStatusFilter !== "all" && f.severity !== state.flowStatusFilter) return false;
      if (state.clusterFilterId !== null && f.cluster_id !== state.clusterFilterId) return false;
      if (q) {
        const hay = `${f.flow_id} ${f.classification} ${f.protocol} ${f.dst_port}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    dom.flowCountLabel.textContent = state.clusterFilterId !== null
      ? `${filtered.length} in C${state.clusterFilterId}`
      : `${filtered.length} flows`;

    if (!filtered.length) {
      dom.flowTableBody.innerHTML = `<tr><td colspan="9" class="empty-state">No flows match the active filter.</td></tr>`;
      return;
    }

    const emptyRow = dom.flowTableBody.querySelector("td.empty-state");
    if (emptyRow) dom.flowTableBody.innerHTML = "";

    const slice = filtered.slice(0, 40);
    const keepIds = new Set(slice.map((f) => f.flow_id));
    const existingRows = new Map();
    Array.from(dom.flowTableBody.querySelectorAll("tr[data-flow-id]")).forEach((tr) => {
      if (!keepIds.has(tr.dataset.flowId)) tr.remove();
      else existingRows.set(tr.dataset.flowId, tr);
    });

    const latchMode = requiresSafetyLatch();
    const cMode = state.latestFrame && state.latestFrame.containment ? state.latestFrame.containment.mode : "semi_auto";

    slice.forEach((f, idx) => {
      const selected = state.selectedFlowId === f.flow_id;
      const peakMatch = state.peakFilterFreq !== null && f.dominant_freq > 0 && Math.abs(f.dominant_freq - state.peakFilterFreq) <= 0.09;

      let badgeCls = "badge-normal";
      let badgeTxt = "Normal";
      if (f.containment_action === "DROP") {
        badgeCls = "badge-ok";
        badgeTxt = "Contained";
      } else if (f.containment_action === "SHAPE") {
        badgeCls = "badge-shape";
        badgeTxt = "Shaped";
      } else if (f.classification === "DDOS_SYN_FLOOD") {
        badgeCls = "badge-critical";
        badgeTxt = "SYN Flood";
      } else if (f.classification === "C2_BEACON") {
        badgeCls = "badge-critical";
        badgeTxt = "C2 Beacon";
      } else if (f.classification === "BEACON_SUSPECT") {
        badgeCls = "badge-suspect";
        badgeTxt = "Suspect";
      }

      const isFlagged = f.severity === "critical" || f.severity === "warning";
      const barCls = f.severity === "critical" ? "critical" : f.severity === "warning" ? "warning" : "";
      const clusterTag = f.cluster_id >= 0 ? `<span class="badge badge-neutral mono">C${f.cluster_id}</span>` : `<span class="panel-meta">—</span>`;
      const recAction = f.recommended_action === "SHAPE" ? "SHAPE" : "DROP";
      const recWord = recAction === "SHAPE" ? "Shape" : "Drop";
      const actionLabel = f.blocked ? "Rollback" : (latchMode ? `Arm ${recWord}` : recWord);
      const blockBtnCls = isFlagged ? "btn btn-sm btn-danger js-block" : "btn btn-sm btn-block-idle js-block";
      const sig = `${selected}|${peakMatch}|${badgeTxt}|${f.p_score.toFixed(0)}|${f.dominant_freq.toFixed(2)}|${f.packet_rate.toFixed(1)}|${f.iat_cv.toFixed(2)}|${f.flags.syn_only}/${f.flags.syn_ack}|${f.cluster_id}|${f.blocked}|${f.containment_action || ""}|${recAction}|${latchMode}|${cMode}|${isFlagged}`;

      let tr = existingRows.get(f.flow_id);
      if (!tr) {
        tr = document.createElement("tr");
        tr.dataset.flowId = f.flow_id;
        tr.tabIndex = 0;
        tr.innerHTML = `
          <td class="tuple-cell">${escapeHtml(f.src_ip)}<span class="tuple-arrow">→</span>${escapeHtml(f.dst_ip)}:${f.dst_port}/${escapeHtml(f.protocol)}</td>
          <td></td>
          <td class="num"></td>
          <td class="num mono"></td>
          <td class="num mono"></td>
          <td class="num mono"></td>
          <td class="num mono"></td>
          <td></td>
          <td class="num"></td>`;
      }

      if (tr.dataset.sig !== sig) {
        tr.dataset.sig = sig;
        tr.className = [selected ? "selected" : "", peakMatch ? "peak-match" : ""].filter(Boolean).join(" ");
        tr.setAttribute("aria-selected", selected ? "true" : "false");
        const cells = tr.children;
        cells[1].innerHTML = `<span class="badge ${badgeCls}">${badgeTxt}</span>`;
        cells[2].innerHTML = `<div class="pscore-cell"><div class="pscore-track"><div class="pscore-fill ${barCls}" style="width:${Math.min(100, f.p_score)}%"></div></div><span class="mono">${f.p_score.toFixed(0)}</span></div>`;
        cells[3].textContent = `${f.dominant_freq.toFixed(2)} Hz`;
        cells[4].textContent = `${f.packet_rate.toFixed(1)}/s`;
        cells[5].textContent = f.iat_cv.toFixed(2);
        cells[6].textContent = `${f.flags.syn_only}/${f.flags.syn_ack}`;
        cells[7].innerHTML = clusterTag;

        const wantUnblock = Boolean(f.blocked);
        if (wantUnblock) {
          cells[8].innerHTML = `<button type="button" class="btn btn-sm js-unblock" data-ip="${escapeHtml(f.src_ip)}">Rollback</button>`;
        } else if (cMode === "monitor") {
          cells[8].innerHTML = `<span class="panel-meta">—</span>`;
        } else {
          cells[8].innerHTML = `<button type="button" class="${blockBtnCls}" data-ip="${escapeHtml(f.src_ip)}" data-cls="${escapeHtml(f.classification)}" data-action="${recAction}">${actionLabel}</button>`;
        }
      }

      if (state.flashFlowIds.has(f.flow_id)) {
        state.flashFlowIds.delete(f.flow_id);
        tr.classList.remove("alert-sweep-once");
        void tr.offsetWidth;
        tr.classList.add("alert-sweep-once");
      }

      const curAtIdx = dom.flowTableBody.children[idx];
      if (curAtIdx !== tr) dom.flowTableBody.insertBefore(tr, curAtIdx || null);
    });
  }

  function syncLatchCopy() {
    const ip = dom.blockIpInput.value.trim();
    if (state.latchPending) {
      dom.safetyLatchLabel.textContent = "Applying rule…";
    } else if (state.latchArmed) {
      dom.safetyLatchLabel.textContent = `Armed — press Enter to block ${ip || "IP"}`;
    } else {
      dom.safetyLatchLabel.textContent = ip ? `Slide to block ${ip}` : "Enter IP, then slide to block";
    }
  }

  function resetLatch(stateName = "idle") {
    if (state.latchArmTimer) {
      window.clearTimeout(state.latchArmTimer);
      state.latchArmTimer = null;
    }
    state.latchArmed = false;
    state.latchPending = false;
    dom.safetyLatch.dataset.state = stateName;
    dom.safetyLatch.classList.remove("dragging", "armed", "pending");
    dom.safetyLatch.classList.toggle("error", stateName === "error");
    dom.safetyLatchFill.style.width = "0%";
    dom.safetyLatchThumb.style.transform = "translateX(0px)";
    syncLatchCopy();
  }

  function renderContainment(c) {
    if (!c) return;
    const isLive = requiresSafetyLatch();
    dom.blockModeHint.textContent = isLive ? "Safety latch required" : "Single-click (SIM)";
    dom.manualBlockSubmitBtn.classList.toggle("hidden", isLive);
    dom.liveSafetyLatchWrap.classList.toggle("hidden", !isLive);
    syncLatchCopy();
  }

  function renderClustersAndAlerts(clusters, alerts) {
    // Track strictly NEW critical alerts after initial seed so only fresh arrivals sweep once
    if (alerts && alerts.length) {
      if (!state.alertsSeeded) {
        alerts.forEach((al) => state.seenAlertIds.add(al.id));
        state.alertsSeeded = true;
      } else {
        alerts.forEach((al) => {
          if (!state.seenAlertIds.has(al.id)) {
            state.seenAlertIds.add(al.id);
            if (al.severity === "critical") {
              state.flashAlertIds.add(al.id);
              state.flashFlowIds.add(al.flow_id);
            }
          }
        });
      }
    }

    dom.clusterCount.textContent = String((clusters || []).length);
    const clusterSig = JSON.stringify((clusters || []).map((cl) => [cl.cluster_id, cl.count, cl.avg_p_score, cl.avg_freq_hz, cl.label]));
    if (clusterSig !== state.lastClusterSig) {
      state.lastClusterSig = clusterSig;
      if (!clusters || !clusters.length) {
        dom.clusterList.innerHTML = `<li class="empty-state">No correlated clusters detected.</li>`;
      } else {
        dom.clusterList.innerHTML = clusters
          .map(
            (cl) => `
            <li class="list-row alert-row" data-cluster-id="${cl.cluster_id}" tabindex="0" role="button">
              <div class="list-row-top">
                <span style="font-weight:600; font-size: var(--text-xs);">C${cl.cluster_id}: ${escapeHtml(cl.label)}</span>
                <span class="badge ${cl.avg_p_score >= 68 ? "badge-critical" : cl.avg_p_score >= 50 ? "badge-warning" : "badge-neutral"} mono">P=${cl.avg_p_score.toFixed(0)}</span>
              </div>
              <div class="list-row-detail mono">${cl.count} flows · mean f=${cl.avg_freq_hz.toFixed(2)} Hz · ${escapeHtml(cl.src_ips.join(", "))}</div>
            </li>`
          )
          .join("");
      }
    }

    dom.alertCount.textContent = String((alerts || []).length);
    const alertSig = JSON.stringify((alerts || []).slice(0, 20).map((al) => [al.id, al.message]));
    if (alertSig !== state.lastAlertSig) {
      state.lastAlertSig = alertSig;
      if (!alerts || !alerts.length) {
        dom.alertList.innerHTML = `<li class="empty-state">No anomalies triggered.</li>`;
      } else {
        dom.alertList.innerHTML = alerts.slice(0, 20)
          .map((al) => {
            const sweep = state.flashAlertIds.has(al.id) ? " alert-sweep-once" : "";
            state.flashAlertIds.delete(al.id);
            const target = `${al.src_ip || ""}${al.dst_ip ? ` → ${al.dst_ip}:${al.dst_port}` : ""}`;
            const periodTxt = al.dominant_freq > 0 ? ` (T=${(1 / al.dominant_freq).toFixed(1)}s)` : "";
            const meta = al.classification === "DDOS_SYN_FLOOD"
              ? `SYN flood · P=${Number(al.p_score || 0).toFixed(0)}`
              : `P=${Number(al.p_score || 0).toFixed(0)} · f0=${Number(al.dominant_freq || 0).toFixed(2)} Hz${periodTxt}`;
            return `
            <li class="list-row alert-row alert-card-3t${sweep}" data-flow-id="${escapeHtml(al.flow_id)}" tabindex="0" role="button">
              <div class="list-row-top">
                <span class="badge ${al.severity === "critical" ? "badge-critical" : "badge-suspect"}">${escapeHtml(al.classification.replace(/_/g, " "))}</span>
                <span class="panel-meta mono">${formatTime(al.timestamp)}</span>
              </div>
              <div class="alert-target mono">${escapeHtml(target)}</div>
              <div class="list-row-detail mono">${escapeHtml(meta)}</div>
            </li>`;
          })
          .join("");
      }
    }
  }

  function renderFrame(frame) {
    state.latestFrame = frame;
    if (!state.dspSynced && frame.dsp_config) {
      state.dspSynced = true;
      lab.applyToControls(frame.dsp_config);
    }
    renderModeUI(frame);
    renderKPIs(frame.kpis);
    renderMeters(frame);
    renderSyncStrip();
    renderAnalysis(frame.analysis, frame.dsp_config);
    renderClustersAndAlerts(frame.clusters, frame.alerts);
    renderFlows(frame.flows);
    renderContainment(frame.containment);
    workspace.render(frame);
  }

  // Coalesce bursty SocketIO updates into one rAF paint per frame
  function scheduleFrame(frame) {
    state.pendingFrame = frame;
    if (state.rafId) return;
    state.rafId = window.requestAnimationFrame(() => {
      state.rafId = 0;
      const next = state.pendingFrame;
      state.pendingFrame = null;
      if (next && !state.paused) renderFrame(next);
    });
  }

  // Containment Actions
  async function handleContainIp(ip, reason, action = "DROP") {
    dom.blockError.classList.add("hidden");
    const useLatch = requiresSafetyLatch();
    const verb = action === "SHAPE" ? "shape" : "drop";
    if (useLatch) {
      state.latchPending = true;
      dom.safetyLatch.classList.add("pending");
      syncLatchCopy();
    }
    try {
      const data = await apiPost(`/api/containment/${verb}`, { ip, reason });
      dom.blockIpInput.value = "";
      renderContainment(data.containment);
      if (useLatch) resetLatch("idle");
      toast(`${action} applied to ${ip} (${data.result.backend || "virtual"}).`, "success");
      fetchSnapshot();
    } catch (err) {
      dom.blockError.textContent = err.message;
      dom.blockError.classList.remove("hidden");
      if (useLatch) resetLatch("error");
      if (err.payload && err.payload.containment) renderContainment(err.payload.containment);
      toast(err.status === 403 ? `Refused: protected allowlist (${ip})` : err.message, "error");
    }
  }

  async function handleUnblockIp(ip) {
    try {
      const data = await apiPost("/api/containment/rollback", { ip, reason: "Operator rollback" });
      renderContainment(data.containment);
      toast(`Rolled back rule for ${ip}.`, "success");
      fetchSnapshot();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function armLatchForIp(ip, action = "DROP") {
    workspace.switchView("containment");
    workspace.setManualAction(action);
    dom.blockIpInput.value = ip;
    resetLatch("idle");
    window.requestAnimationFrame(() => dom.safetyLatchThumb.focus());
    toast(`Loaded ${ip} (${action}) into Live Safety Latch — slide or press Enter twice.`, "info");
  }

  // Wire Bencho Slide-to-Confirm Safety Latch (pointer drag + keyboard 2-step)
  let dragStartX = 0;
  let dragMaxX = 1;
  let dragProgress = 0;
  let isDraggingLatch = false;

  dom.blockIpInput.addEventListener("input", () => {
    if (state.latchArmed) resetLatch("idle");
    else syncLatchCopy();
  });

  dom.safetyLatchThumb.addEventListener("pointerdown", (e) => {
    if (state.latchPending) return;
    const ip = dom.blockIpInput.value.trim();
    if (!ip) {
      dom.blockError.textContent = "Enter an IPv4 or IPv6 address first.";
      dom.blockError.classList.remove("hidden");
      resetLatch("error");
      return;
    }
    dom.blockError.classList.add("hidden");
    isDraggingLatch = true;
    dragStartX = e.clientX;
    dragMaxX = Math.max(1, dom.safetyLatch.clientWidth - dom.safetyLatchThumb.offsetWidth - 6);
    dragProgress = 0;
    dom.safetyLatch.classList.add("dragging");
    dom.safetyLatchThumb.setPointerCapture(e.pointerId);
  });

  dom.safetyLatchThumb.addEventListener("pointermove", (e) => {
    if (!isDraggingLatch) return;
    const dx = Math.max(0, Math.min(dragMaxX, e.clientX - dragStartX));
    dragProgress = dx / dragMaxX;
    dom.safetyLatchThumb.style.transform = `translateX(${dx}px)`;
    dom.safetyLatchFill.style.width = `${(dragProgress * 100).toFixed(1)}%`;
    if (dragProgress >= 0.88) {
      dom.safetyLatchLabel.textContent = `Release to block ${dom.blockIpInput.value.trim()}`;
    } else {
      syncLatchCopy();
    }
  });

  function finishLatchDrag(e) {
    if (!isDraggingLatch) return;
    isDraggingLatch = false;
    dom.safetyLatch.classList.remove("dragging");
    try {
      dom.safetyLatchThumb.releasePointerCapture(e.pointerId);
    } catch (_err) {
      /* ignore if capture lost */
    }
    if (dragProgress >= 0.88) {
      dom.safetyLatchThumb.style.transform = `translateX(${dragMaxX}px)`;
      dom.safetyLatchFill.style.width = "100%";
      handleContainIp(dom.blockIpInput.value.trim(), "Live safety-latch containment", workspace.getManualAction());
    } else {
      resetLatch("idle");
    }
  }

  dom.safetyLatchThumb.addEventListener("pointerup", finishLatchDrag);
  dom.safetyLatchThumb.addEventListener("pointercancel", finishLatchDrag);

  dom.safetyLatchThumb.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      resetLatch("idle");
      return;
    }
    if (e.key !== "Enter" && e.key !== " ") return;
    e.preventDefault();
    if (state.latchPending) return;
    const ip = dom.blockIpInput.value.trim();
    if (!ip) {
      dom.blockError.textContent = "Enter an IPv4 or IPv6 address first.";
      dom.blockError.classList.remove("hidden");
      resetLatch("error");
      return;
    }
    if (!state.latchArmed) {
      state.latchArmed = true;
      dom.safetyLatch.classList.add("armed");
      dom.safetyLatchFill.style.width = "50%";
      syncLatchCopy();
      state.latchArmTimer = window.setTimeout(() => resetLatch("idle"), 5000);
    } else {
      if (state.latchArmTimer) window.clearTimeout(state.latchArmTimer);
      state.latchArmed = false;
      dom.safetyLatchFill.style.width = "100%";
      handleContainIp(ip, "Live safety-latch containment (keyboard)", workspace.getManualAction());
    }
  });

  async function selectFlow(flowId) {
    state.selectedFlowId = flowId || null;
    renderSyncStrip();
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(`42${JSON.stringify(["select_flow", { flow_id: state.selectedFlowId }])}`);
    }
    try {
      const param = state.selectedFlowId ? encodeURIComponent(state.selectedFlowId) : "__global__";
      const frame = await apiGet(`/api/telemetry?flow_id=${param}`);
      scheduleFrame(frame);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function fetchSnapshot() {
    try {
      const frame = await apiGet("/api/telemetry");
      if (!state.paused) scheduleFrame(frame);
    } catch (_err) {
      /* transient poll miss handled by reconnect */
    }
  }

  // Event Listeners
  dom.scenarioSelect.addEventListener("change", async () => {
    const scenario = dom.scenarioSelect.value;
    try {
      state.selectedFlowId = null;
      state.peakFilterFreq = null;
      state.clusterFilterId = null;
      state.alertsSeeded = false;
      state.seenAlertIds.clear();
      const data = await apiPost("/api/sim/start", { scenario, prewarm_sec: 36 });
      if (data.frame) scheduleFrame(data.frame);
      toast(`Simulator running: ${scenario}.`, "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  dom.simToggleBtn.addEventListener("click", async () => {
    const running = state.latestFrame && state.latestFrame.sim && state.latestFrame.sim.running;
    try {
      if (running) {
        await apiPost("/api/sim/stop", {});
        toast("Simulator stopped.", "info");
      } else {
        await apiPost("/api/sim/start", { scenario: dom.scenarioSelect.value, prewarm_sec: 36 });
        toast("Simulator started.", "success");
      }
      await fetchSnapshot();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  dom.c2ShiftBtn.addEventListener("click", async () => {
    try {
      const data = await apiPost("/api/sim/shift", {});
      if (state.latestFrame && data.sim) {
        state.latestFrame.sim = data.sim;
        renderModeUI(state.latestFrame);
      }
      toast(`C2 beacon shifted to ${data.shift.interval_sec.toFixed(1)}s (${data.shift.freq_hz.toFixed(2)} Hz).`, "info");
      await fetchSnapshot();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  dom.liveRestartBtn.addEventListener("click", async () => {
    const iface = dom.liveIfaceSelect.value || undefined;
    try {
      await apiPost("/api/mode", { mode: "live", interface: iface });
      await fetchSnapshot();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  dom.streamPauseBtn.addEventListener("click", () => {
    state.paused = !state.paused;
    dom.streamPauseBtn.setAttribute("aria-pressed", state.paused ? "true" : "false");
    dom.streamPauseLabel.textContent = state.paused ? "Resume" : "Pause";
    updateConnIndicator();
  });

  dom.clearPeakBtn.addEventListener("click", () => {
    state.peakFilterFreq = null;
    renderSyncStrip();
    if (state.latestFrame) renderFlows(state.latestFrame.flows);
  });

  dom.resetScopeBtn.addEventListener("click", () => {
    state.peakFilterFreq = null;
    state.clusterFilterId = null;
    selectFlow(null);
  });

  dom.filterTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      state.flowStatusFilter = tab.dataset.filter;
      state.clusterFilterId = null;
      dom.filterTabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
      });
      if (state.latestFrame) renderFlows(state.latestFrame.flows);
    });
  });

  dom.flowSearch.addEventListener("input", () => {
    state.flowSearch = dom.flowSearch.value;
    if (state.latestFrame) renderFlows(state.latestFrame.flows);
  });

  dom.flowTableBody.addEventListener("click", (e) => {
    const blockBtn = e.target.closest(".js-block");
    if (blockBtn) {
      e.stopPropagation();
      const act = blockBtn.dataset.action === "SHAPE" ? "SHAPE" : "DROP";
      if (requiresSafetyLatch()) {
        armLatchForIp(blockBtn.dataset.ip, act);
      } else {
        handleContainIp(blockBtn.dataset.ip, `Operator ${act.toLowerCase()} (${blockBtn.dataset.cls || "flow"})`, act);
      }
      return;
    }
    const unblockBtn = e.target.closest(".js-unblock");
    if (unblockBtn) {
      e.stopPropagation();
      handleUnblockIp(unblockBtn.dataset.ip);
      return;
    }
    const row = e.target.closest("tr[data-flow-id]");
    if (row) {
      const fid = row.dataset.flowId;
      selectFlow(fid);
      workspace.switchView("lab");
    }
  });

  dom.flowTableBody.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    if (e.target.closest("button")) return;
    const row = e.target.closest("tr[data-flow-id]");
    if (row) {
      e.preventDefault();
      const fid = row.dataset.flowId;
      selectFlow(fid);
      workspace.switchView("lab");
    }
  });

  dom.manualBlockForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const ip = dom.blockIpInput.value.trim();
    if (!ip) {
      dom.blockError.textContent = "Enter an IPv4 or IPv6 address.";
      dom.blockError.classList.remove("hidden");
      return;
    }
    const act = workspace.getManualAction();
    if (requiresSafetyLatch()) {
      armLatchForIp(ip, act);
      return;
    }
    handleContainIp(ip, `Manual operator ${act.toLowerCase()}`, act);
  });

  dom.clusterList.addEventListener("click", (e) => {
    const item = e.target.closest("[data-cluster-id]");
    if (!item) return;
    const cid = Number(item.dataset.clusterId);
    state.clusterFilterId = state.clusterFilterId === cid ? null : cid;
    if (state.latestFrame) renderFlows(state.latestFrame.flows);
    toast(state.clusterFilterId !== null ? `Filtered Flow Matrix to Cluster C${cid}.` : "Cleared cluster filter.", "info");
  });

  dom.clusterList.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const item = e.target.closest("[data-cluster-id]");
    if (!item) return;
    e.preventDefault();
    item.click();
  });

  dom.alertList.addEventListener("click", (e) => {
    const item = e.target.closest("[data-flow-id]");
    if (item) {
      selectFlow(item.dataset.flowId);
      workspace.switchView("lab");
    }
  });

  dom.alertList.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const item = e.target.closest("[data-flow-id]");
    if (!item) return;
    e.preventDefault();
    selectFlow(item.dataset.flowId);
  });

  // Zero-Dependency Engine.IO v4 / Socket.IO v4 WebSocket Client
  function startPollingFallback() {
    if (state.pollTimer) return;
    state.pollTimer = window.setInterval(() => {
      if (!state.wsConnected && !state.paused) fetchSnapshot();
    }, 900);
  }

  function stopPollingFallback() {
    if (state.pollTimer) {
      window.clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function connectSocket() {
    if (state.reconnectTimer) {
      window.clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${window.location.host}/socket.io/?EIO=4&transport=websocket`;

    let ws;
    try {
      ws = new WebSocket(wsUrl);
    } catch (_err) {
      state.wsConnected = false;
      updateConnIndicator();
      startPollingFallback();
      return;
    }

    state.ws = ws;
    ws.addEventListener("message", (evt) => {
      const msg = String(evt.data || "");
      if (msg.startsWith("0")) {
        ws.send("40");
      } else if (msg === "2") {
        ws.send("3");
      } else if (msg.startsWith("40")) {
        state.wsConnected = true;
        state.reconnectAttempts = 0;
        stopPollingFallback();
        updateConnIndicator();
      } else if (msg.startsWith("42")) {
        try {
          const parsed = JSON.parse(msg.slice(2));
          if (Array.isArray(parsed) && parsed[0] === "telemetry_frame" && parsed[1]) {
            if (!state.paused) scheduleFrame(parsed[1]);
          }
        } catch (_e) {
          /* ignore malformed frame */
        }
      }
    });

    ws.addEventListener("close", () => {
      state.wsConnected = false;
      updateConnIndicator();
      startPollingFallback();
      const delay = Math.min(6000, 1000 * Math.pow(1.4, state.reconnectAttempts++));
      state.reconnectTimer = window.setTimeout(connectSocket, delay);
    });

    ws.addEventListener("error", () => {
      /* close event handles backoff cleanly */
    });
  }

  // Boot: hydrate immediately over HTTP, then attach WebSocket stream
  updateConnIndicator();
  fetchSnapshot().finally(connectSocket);
})();
