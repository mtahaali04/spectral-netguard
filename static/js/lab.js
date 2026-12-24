/* Spectral NetGuard — Interactive DSP Filter Lab & PCAP Replay Scrubber */

(function (global) {
  "use strict";

  const DEFAULT_DSP = {
    fs: 10,
    window_sec: 60,
    window_fn: "hann",
    detrend: "linear",
    spectrum_method: "welch",
    filter_type: "none",
    low_cut: 0.08,
    high_cut: 2.5,
    filter_order: 4,
    signal_metric: "count",
  };

  function initLab({ apiPost, onDspApplied, onPcapUpdated, toast }) {
    const els = {
      methodBtns: Array.from(document.querySelectorAll("[data-method]")),
      windowFn: document.getElementById("windowFnSelect"),
      detrend: document.getElementById("detrendSelect"),
      fsInput: document.getElementById("fsInput"),
      winSecInput: document.getElementById("winSecInput"),
      metricSelect: document.getElementById("metricSelect"),
      filterType: document.getElementById("filterTypeSelect"),
      filterOrder: document.getElementById("filterOrderSelect"),
      lowCutField: document.getElementById("lowCutField"),
      highCutField: document.getElementById("highCutField"),
      lowCutRange: document.getElementById("lowCutRange"),
      highCutRange: document.getElementById("highCutRange"),
      lowCutVal: document.getElementById("lowCutVal"),
      highCutVal: document.getElementById("highCutVal"),
      nyquistLabel: document.getElementById("nyquistLabel"),
      applyBtn: document.getElementById("applyDspBtn"),
      resetBtn: document.getElementById("resetDspBtn"),
      // PCAP controls
      pcapUploadBtn: document.getElementById("pcapUploadBtn"),
      pcapFileInput: document.getElementById("pcapFileInput"),
      pcapDemoBtn: document.getElementById("pcapDemoBtn"),
      pcapPlayBtn: document.getElementById("pcapPlayBtn"),
      pcapScrubber: document.getElementById("pcapScrubber"),
      pcapTimeCur: document.getElementById("pcapTimeCur"),
      pcapTimeDur: document.getElementById("pcapTimeDur"),
      pcapFileLabel: document.getElementById("pcapFileLabel"),
      pcapSpeedBtns: Array.from(document.querySelectorAll(".pcap-speed")),
    };

    let activeMethod = DEFAULT_DSP.spectrum_method;
    let isScrubbing = false;

    function syncFilterVisibility() {
      const ft = els.filterType.value;
      const fs = Math.max(2, Number(els.fsInput.value) || 10);
      const nyq = fs / 2;
      els.nyquistLabel.textContent = `Nyq ${nyq.toFixed(1)} Hz`;

      const maxCut = Math.max(0.2, Number((nyq * 0.94).toFixed(2)));
      els.lowCutRange.max = String(maxCut);
      els.highCutRange.max = String(maxCut);
      if (Number(els.lowCutRange.value) > maxCut) els.lowCutRange.value = String(maxCut * 0.25);
      if (Number(els.highCutRange.value) > maxCut) els.highCutRange.value = String(maxCut);

      els.lowCutVal.textContent = `${Number(els.lowCutRange.value).toFixed(2)} Hz`;
      els.highCutVal.textContent = `${Number(els.highCutRange.value).toFixed(2)} Hz`;

      const showLow = ft === "highpass" || ft === "bandpass" || ft === "bandstop";
      const showHigh = ft === "lowpass" || ft === "bandpass" || ft === "bandstop";
      els.lowCutField.classList.toggle("hidden", !showLow);
      els.highCutField.classList.toggle("hidden", !showHigh);
      els.filterOrder.disabled = ft === "none";
    }

    function readConfig() {
      let low = Number(els.lowCutRange.value);
      let high = Number(els.highCutRange.value);
      const ft = els.filterType.value;
      if ((ft === "bandpass" || ft === "bandstop") && low >= high) {
        high = Math.min(Number(els.highCutRange.max), low + 0.2);
        els.highCutRange.value = String(high.toFixed(2));
      }
      return {
        fs: Math.max(2, Math.min(50, Number(els.fsInput.value) || 10)),
        window_sec: Math.max(10, Math.min(180, Number(els.winSecInput.value) || 60)),
        window_fn: els.windowFn.value,
        detrend: els.detrend.value,
        spectrum_method: activeMethod,
        filter_type: ft,
        low_cut: low,
        high_cut: high,
        filter_order: Number(els.filterOrder.value) || 4,
        signal_metric: els.metricSelect.value,
      };
    }

    function applyToControls(cfg) {
      if (!cfg) return;
      activeMethod = cfg.spectrum_method || "welch";
      els.methodBtns.forEach((b) => b.classList.toggle("active", b.dataset.method === activeMethod));
      els.windowFn.value = cfg.window_fn || "hann";
      els.detrend.value = cfg.detrend || "linear";
      els.fsInput.value = String(cfg.fs ?? 10);
      els.winSecInput.value = String(cfg.window_sec ?? 60);
      els.metricSelect.value = cfg.signal_metric || "count";
      els.filterType.value = cfg.filter_type || "none";
      els.filterOrder.value = String(cfg.filter_order ?? 4);
      els.lowCutRange.value = String(cfg.low_cut ?? 0.08);
      els.highCutRange.value = String(cfg.high_cut ?? 2.5);
      syncFilterVisibility();
    }

    async function submitDsp(patch) {
      const cfg = { ...readConfig(), ...(patch || {}) };
      try {
        const res = await apiPost("/api/dsp/config", cfg);
        applyToControls(res.dsp_config);
        onDspApplied(res);
      } catch (err) {
        toast(err.message || "Failed to update DSP settings.", "error");
      }
    }

    // Spectrum method segmented toggle applies immediately
    els.methodBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeMethod = btn.dataset.method;
        els.methodBtns.forEach((b) => b.classList.toggle("active", b === btn));
        submitDsp({ spectrum_method: activeMethod });
      });
    });

    els.filterType.addEventListener("change", syncFilterVisibility);
    els.fsInput.addEventListener("input", syncFilterVisibility);
    els.lowCutRange.addEventListener("input", () => {
      els.lowCutVal.textContent = `${Number(els.lowCutRange.value).toFixed(2)} Hz`;
    });
    els.highCutRange.addEventListener("input", () => {
      els.highCutVal.textContent = `${Number(els.highCutRange.value).toFixed(2)} Hz`;
    });

    els.applyBtn.addEventListener("click", () => {
      submitDsp();
      toast("DSP pipeline updated.", "success");
    });

    els.resetBtn.addEventListener("click", () => {
      applyToControls(DEFAULT_DSP);
      submitDsp(DEFAULT_DSP);
      toast("DSP settings reset to defaults.", "success");
    });

    // PCAP Replay Scrubber Controls
    function syncPcapState(pcap) {
      if (!pcap) return;
      const dur = Math.max(0.1, Number(pcap.duration_sec) || 60);
      const pos = Math.max(0, Math.min(dur, Number(pcap.position_sec) || 0));
      els.pcapScrubber.max = String(dur);
      if (!isScrubbing) {
        els.pcapScrubber.value = String(pos);
        els.pcapTimeCur.textContent = `${pos.toFixed(1)}s`;
      }
      els.pcapTimeDur.textContent = `${dur.toFixed(1)}s`;
      els.pcapPlayBtn.textContent = pcap.playing ? "Pause" : "Play";
      els.pcapFileLabel.textContent = pcap.loaded
        ? `${pcap.filename} · ${pcap.packet_count} pkts`
        : "No capture loaded";
      els.pcapSpeedBtns.forEach((btn) => {
        btn.classList.toggle("active", Number(btn.dataset.speed) === Number(pcap.speed || 1));
      });
    }

    els.pcapUploadBtn.addEventListener("click", () => els.pcapFileInput.click());
    els.pcapFileInput.addEventListener("change", async () => {
      const file = els.pcapFileInput.files && els.pcapFileInput.files[0];
      if (!file) return;
      const fd = new FormData();
      fd.append("file", file);
      try {
        const resp = await fetch("/api/pcap/upload", { method: "POST", body: fd });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Upload failed");
        syncPcapState(data.pcap);
        onPcapUpdated(data);
        toast(`Loaded ${data.pcap.filename} (${data.pcap.packet_count} packets).`, "success");
      } catch (err) {
        toast(err.message || "PCAP upload failed.", "error");
      } finally {
        els.pcapFileInput.value = "";
      }
    });

    els.pcapDemoBtn.addEventListener("click", async () => {
      try {
        const data = await apiPost("/api/pcap/demo", {});
        syncPcapState(data.pcap);
        onPcapUpdated(data);
        toast(`Loaded sample capture (${data.pcap.packet_count} packets).`, "success");
      } catch (err) {
        toast(err.message || "Could not load sample PCAP.", "error");
      }
    });

    els.pcapPlayBtn.addEventListener("click", async () => {
      const action = els.pcapPlayBtn.textContent.trim().toLowerCase() === "pause" ? "pause" : "play";
      try {
        const data = await apiPost("/api/pcap/control", { action });
        syncPcapState(data.pcap);
        onPcapUpdated(data);
      } catch (err) {
        toast(err.message || "Replay control failed.", "error");
      }
    });

    els.pcapScrubber.addEventListener("pointerdown", () => {
      isScrubbing = true;
    });
    els.pcapScrubber.addEventListener("input", () => {
      els.pcapTimeCur.textContent = `${Number(els.pcapScrubber.value).toFixed(1)}s`;
    });
    els.pcapScrubber.addEventListener("change", async () => {
      isScrubbing = false;
      const pos = Number(els.pcapScrubber.value);
      try {
        const data = await apiPost("/api/pcap/control", { action: "seek", value: pos });
        syncPcapState(data.pcap);
        onPcapUpdated(data);
      } catch (err) {
        toast(err.message || "Seek failed.", "error");
      }
    });

    els.pcapSpeedBtns.forEach((btn) => {
      btn.addEventListener("click", async () => {
        const speed = Number(btn.dataset.speed);
        try {
          const data = await apiPost("/api/pcap/control", { action: "speed", value: speed });
          syncPcapState(data.pcap);
          onPcapUpdated(data);
        } catch (err) {
          toast(err.message || "Could not set replay speed.", "error");
        }
      });
    });

    syncFilterVisibility();

    return {
      applyToControls,
      syncPcapState,
    };
  }

  global.SpectralLab = { initLab };
})(window);
