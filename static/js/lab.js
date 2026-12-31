/* Spectral NetGuard — BoardUI Controls, Interactive DSP Filter Lab & Precision PCAP Scrubber */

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

  function formatTimecode(sec) {
    const s = Math.max(0, Number(sec) || 0);
    const mins = Math.floor(s / 60);
    const rem = s - mins * 60;
    const remStr = rem < 10 ? `0${rem.toFixed(1)}` : rem.toFixed(1);
    return `${String(mins).padStart(2, "0")}:${remStr}`;
  }

  /* -------------------------------------------------------------------
   * BoardUI Segmented Control with Sliding Active Pill & Keyboard Nav
   * ------------------------------------------------------------------- */
  function createSegmentedController(container, onChange) {
    if (!container) return { sync: () => {} };
    const indicator = container.querySelector(".seg-indicator");
    const buttons = Array.from(container.querySelectorAll(".seg-btn"));

    function positionPill() {
      if (!indicator) return;
      const active = buttons.find((b) => b.classList.contains("active"));
      if (!active || container.offsetParent === null) {
        indicator.style.width = "0px";
        return;
      }
      indicator.style.width = `${active.offsetWidth}px`;
      indicator.style.transform = `translateX(${active.offsetLeft}px)`;
    }

    function setActive(targetBtn, emit = false) {
      buttons.forEach((b) => {
        const isActive = b === targetBtn;
        b.classList.toggle("active", isActive);
        b.setAttribute("aria-checked", isActive ? "true" : "false");
        b.tabIndex = isActive ? 0 : -1;
      });
      positionPill();
      if (emit && onChange) onChange(targetBtn);
    }

    buttons.forEach((btn, idx) => {
      btn.addEventListener("click", () => setActive(btn, true));
      btn.addEventListener("keydown", (e) => {
        let nextIdx = -1;
        if (e.key === "ArrowRight" || e.key === "ArrowDown") nextIdx = (idx + 1) % buttons.length;
        else if (e.key === "ArrowLeft" || e.key === "ArrowUp") nextIdx = (idx - 1 + buttons.length) % buttons.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = buttons.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          buttons[nextIdx].focus();
          setActive(buttons[nextIdx], true);
        }
      });
    });

    const ro = new ResizeObserver(() => window.requestAnimationFrame(positionPill));
    ro.observe(container);
    window.addEventListener("resize", positionPill);

    const initial = buttons.find((b) => b.classList.contains("active")) || buttons[0];
    if (initial) setActive(initial, false);

    return {
      sync(matchFn) {
        const found = buttons.find(matchFn);
        if (found) setActive(found, false);
        else positionPill();
      },
      reposition: positionPill,
    };
  }

  /* -------------------------------------------------------------------
   * BoardUI Status-Dot Dropdown (backed by hidden native <select>)
   * ------------------------------------------------------------------- */
  let openDropdownClose = null;

  function initBoardDropdown(wrapper, selectEl, onSelect) {
    if (!wrapper || !selectEl) return { sync: () => {} };

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "bd-trigger";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    const labelAttr = wrapper.getAttribute("aria-label");
    if (labelAttr) trigger.setAttribute("aria-label", labelAttr);
    trigger.innerHTML = `
      <span class="bd-trigger-main">
        <span class="bd-dot neutral" aria-hidden="true"></span>
        <span class="bd-trigger-text"></span>
      </span>
      <svg class="bd-caret" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <polyline points="6 9 12 15 18 9" />
      </svg>`;
    wrapper.appendChild(trigger);

    const menu = document.createElement("ul");
    menu.className = "bd-menu hidden";
    menu.setAttribute("role", "listbox");
    document.body.appendChild(menu);

    let focusedIdx = 0;

    function getOptions() {
      return Array.from(selectEl.options).map((opt) => ({
        value: opt.value,
        label: opt.textContent,
        dot: opt.dataset.dot || "neutral",
      }));
    }

    function syncTrigger() {
      const opts = getOptions();
      const cur = opts.find((o) => o.value === selectEl.value) || opts[0];
      if (!cur) return;
      const dotEl = trigger.querySelector(".bd-dot");
      dotEl.className = `bd-dot ${cur.dot}`;
      trigger.querySelector(".bd-trigger-text").textContent = cur.label;
    }

    function renderMenu() {
      const opts = getOptions();
      menu.innerHTML = opts
        .map(
          (o, i) => `
          <li class="bd-option${i === focusedIdx ? " focused" : ""}" role="option" data-value="${o.value}" aria-selected="${o.value === selectEl.value ? "true" : "false"}">
            <span class="bd-option-main">
              <span class="bd-dot ${o.dot}" aria-hidden="true"></span>
              <span>${o.label}</span>
            </span>
            <span class="bd-option-check" aria-hidden="true">✓</span>
          </li>`
        )
        .join("");
    }

    function positionMenu() {
      const rect = trigger.getBoundingClientRect();
      menu.style.minWidth = `${Math.max(176, Math.round(rect.width))}px`;
      const estH = menu.offsetHeight || 160;
      const spaceBelow = window.innerHeight - rect.bottom;
      const top = spaceBelow < estH + 10 && rect.top > estH + 10 ? rect.top - estH - 4 : rect.bottom + 4;
      const left = Math.min(rect.left, window.innerWidth - Math.max(176, rect.width) - 8);
      menu.style.top = `${Math.max(6, top)}px`;
      menu.style.left = `${Math.max(6, left)}px`;
    }

    function closeMenu() {
      menu.classList.add("hidden");
      trigger.setAttribute("aria-expanded", "false");
      if (openDropdownClose === closeMenu) openDropdownClose = null;
    }

    function openMenu() {
      if (openDropdownClose && openDropdownClose !== closeMenu) openDropdownClose();
      const opts = getOptions();
      focusedIdx = Math.max(0, opts.findIndex((o) => o.value === selectEl.value));
      renderMenu();
      menu.classList.remove("hidden");
      trigger.setAttribute("aria-expanded", "true");
      positionMenu();
      openDropdownClose = closeMenu;
    }

    function choose(val) {
      const changed = selectEl.value !== val;
      selectEl.value = val;
      syncTrigger();
      closeMenu();
      trigger.focus();
      if (changed) {
        selectEl.dispatchEvent(new Event("change", { bubbles: true }));
        if (onSelect) onSelect(val);
      }
    }

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      if (menu.classList.contains("hidden")) openMenu();
      else closeMenu();
    });

    trigger.addEventListener("keydown", (e) => {
      const opts = getOptions();
      if (menu.classList.contains("hidden")) {
        if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openMenu();
        }
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        closeMenu();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        focusedIdx = (focusedIdx + 1) % opts.length;
        renderMenu();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        focusedIdx = (focusedIdx - 1 + opts.length) % opts.length;
        renderMenu();
      } else if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        if (opts[focusedIdx]) choose(opts[focusedIdx].value);
      }
    });

    menu.addEventListener("click", (e) => {
      const item = e.target.closest(".bd-option");
      if (item) {
        e.stopPropagation();
        choose(item.dataset.value);
      }
    });

    document.addEventListener("click", (e) => {
      if (!wrapper.contains(e.target) && !menu.contains(e.target)) closeMenu();
    });
    window.addEventListener("resize", closeMenu);
    selectEl.addEventListener("change", syncTrigger);

    syncTrigger();
    return { sync: syncTrigger };
  }

  /* -------------------------------------------------------------------
   * DSP Filter Lab & Precision PCAP Replay Scrubber
   * ------------------------------------------------------------------- */
  function initLab({ apiPost, onDspApplied, onPcapUpdated, onFilterPreview, toast }) {
    const els = {
      methodGroup: document.querySelector('[data-seg-group="method"]'),
      speedGroup: document.querySelector('[data-seg-group="speed"]'),
      windowFn: document.getElementById("windowFnSelect"),
      detrend: document.getElementById("detrendSelect"),
      fsInput: document.getElementById("fsInput"),
      winSecInput: document.getElementById("winSecInput"),
      metricSelect: document.getElementById("metricSelect"),
      filterType: document.getElementById("filterTypeSelect"),
      filterDropdown: document.getElementById("filterTypeDropdown"),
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
      // PCAP scrubber
      pcapUploadBtn: document.getElementById("pcapUploadBtn"),
      pcapFileInput: document.getElementById("pcapFileInput"),
      pcapDemoBtn: document.getElementById("pcapDemoBtn"),
      pcapPlayBtn: document.getElementById("pcapPlayBtn"),
      pcapScrubber: document.getElementById("pcapScrubber"),
      pcapTrackFill: document.getElementById("pcapTrackFill"),
      pcapThumbVis: document.getElementById("pcapThumbVis"),
      pcapTicks: document.getElementById("pcapTicks"),
      pcapTimeCur: document.getElementById("pcapTimeCur"),
      pcapTimeDur: document.getElementById("pcapTimeDur"),
      pcapFileLabel: document.getElementById("pcapFileLabel"),
    };

    let activeMethod = DEFAULT_DSP.spectrum_method;
    let isScrubbing = false;
    let lastDur = 60;
    let lastTicksSig = "";

    const methodSeg = createSegmentedController(els.methodGroup, (btn) => {
      activeMethod = btn.dataset.method;
      submitDsp({ spectrum_method: activeMethod });
    });

    const speedSeg = createSegmentedController(els.speedGroup, async (btn) => {
      const speed = Number(btn.dataset.speed);
      try {
        const data = await apiPost("/api/pcap/control", { action: "speed", value: speed });
        syncPcapState(data.pcap);
        onPcapUpdated(data);
      } catch (err) {
        toast(err.message || "Could not set replay speed.", "error");
      }
    });

    const filterDropdownCtrl = initBoardDropdown(els.filterDropdown, els.filterType);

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
      filterDropdownCtrl.sync();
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
        window_sec: Math.max(10, Math.min(300, Number(els.winSecInput.value) || 60)),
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
      methodSeg.sync((b) => b.dataset.method === activeMethod);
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

    function emitFilterPreview() {
      if (!onFilterPreview) return;
      const ft = els.filterType.value;
      if (ft === "none") {
        onFilterPreview(null);
      } else {
        onFilterPreview({
          filter_type: ft,
          low_cut: Number(els.lowCutRange.value),
          high_cut: Number(els.highCutRange.value),
          filter_order: Number(els.filterOrder.value) || 4,
        });
      }
    }

    els.filterType.addEventListener("change", () => {
      syncFilterVisibility();
      emitFilterPreview();
    });
    els.filterOrder.addEventListener("change", emitFilterPreview);
    els.fsInput.addEventListener("input", () => {
      syncFilterVisibility();
      emitFilterPreview();
    });
    els.lowCutRange.addEventListener("input", () => {
      els.lowCutVal.textContent = `${Number(els.lowCutRange.value).toFixed(2)} Hz`;
      emitFilterPreview();
    });
    els.highCutRange.addEventListener("input", () => {
      els.highCutVal.textContent = `${Number(els.highCutRange.value).toFixed(2)} Hz`;
      emitFilterPreview();
    });

    els.applyBtn.addEventListener("click", () => {
      if (onFilterPreview) onFilterPreview(null);
      submitDsp();
      toast("DSP pipeline updated.", "success");
    });

    els.resetBtn.addEventListener("click", () => {
      if (onFilterPreview) onFilterPreview(null);
      applyToControls(DEFAULT_DSP);
      submitDsp(DEFAULT_DSP);
      toast("DSP settings reset to defaults.", "success");
    });

    function paintScrubberVisual(pos, dur) {
      const pct = dur > 0 ? Math.max(0, Math.min(1, pos / dur)) : 0;
      if (els.pcapTrackFill) els.pcapTrackFill.style.transform = `scaleX(${pct})`;
      if (els.pcapThumbVis) els.pcapThumbVis.style.left = `${(pct * 100).toFixed(2)}%`;
      els.pcapTimeCur.textContent = formatTimecode(pos);
      els.pcapTimeDur.textContent = formatTimecode(dur);
    }

    // Derive real anomaly marker positions from active PCAP STFT & flow window
    function syncPcapTicks(frame) {
      if (!els.pcapTicks || !frame || frame.mode !== "pcap" || !frame.pcap || !frame.pcap.loaded) return;
      const dur = Math.max(0.1, Number(frame.pcap.duration_sec) || 60);
      const pos = Math.max(0, Math.min(dur, Number(frame.pcap.position_sec) || 0));
      const ticks = [];

      // Use real STFT frame energy peaks relative to median to mark burst/beacon windows
      const stft = frame.analysis && frame.analysis.dsp && frame.analysis.dsp.stft;
      if (stft && stft.times && stft.times.length > 2 && stft.power_db && stft.power_db.length > 2) {
        const colPeaks = stft.times.map((relT, cIdx) => {
          let peak = -90;
          for (let r = 1; r < stft.power_db.length; r++) {
            const v = stft.power_db[r][cIdx];
            if (v > peak) peak = v;
          }
          return { absT: Math.max(0, Math.min(dur, pos + relT)), peak };
        });
        const sorted = colPeaks.map((p) => p.peak).sort((a, b) => a - b);
        const median = sorted[Math.floor(sorted.length / 2)] || -40;
        let lastTickT = -999;
        colPeaks.forEach((cp) => {
          if (cp.peak >= median + 5.5 && cp.absT - lastTickT >= Math.max(2.5, dur * 0.05)) {
            ticks.push({ t: cp.absT, severity: cp.peak >= median + 10.5 ? "critical" : "warning" });
            lastTickT = cp.absT;
          }
        });
      }

      // Always reflect current critical/suspect flow status at scrubber position if ticks are sparse
      if (!ticks.length && frame.flows && frame.flows.some((f) => f.severity !== "normal")) {
        const hasCrit = frame.flows.some((f) => f.severity === "critical");
        ticks.push({ t: pos, severity: hasCrit ? "critical" : "warning" });
      }

      const sig = JSON.stringify(ticks.map((tk) => [Math.round(tk.t), tk.severity]));
      if (sig === lastTicksSig) return;
      lastTicksSig = sig;
      els.pcapTicks.innerHTML = ticks
        .slice(0, 14)
        .map((tk) => {
          const left = ((tk.t / dur) * 100).toFixed(2);
          return `<button type="button" class="pcap-tick ${tk.severity}" data-seek="${tk.t.toFixed(1)}" style="left:${left}%" title="Jump to ${tk.severity} activity at ${formatTimecode(tk.t)}" aria-label="Jump to ${tk.severity} activity at ${formatTimecode(tk.t)}"></button>`;
        })
        .join("");
    }

    if (els.pcapTicks) {
      els.pcapTicks.addEventListener("click", async (e) => {
        const btn = e.target.closest(".pcap-tick");
        if (!btn) return;
        const pos = Number(btn.dataset.seek);
        try {
          const data = await apiPost("/api/pcap/control", { action: "seek", value: pos });
          syncPcapState(data.pcap);
          onPcapUpdated(data);
        } catch (err) {
          toast(err.message || "Seek failed.", "error");
        }
      });
    }

    function syncPcapState(pcap) {
      if (!pcap) return;
      const dur = Math.max(0.1, Number(pcap.duration_sec) || 60);
      lastDur = dur;
      const pos = Math.max(0, Math.min(dur, Number(pcap.position_sec) || 0));
      els.pcapScrubber.max = String(dur);
      if (!isScrubbing) {
        els.pcapScrubber.value = String(pos);
        paintScrubberVisual(pos, dur);
      }
      els.pcapPlayBtn.textContent = pcap.playing ? "Pause" : "Play";
      els.pcapFileLabel.textContent = pcap.loaded
        ? `${pcap.filename} · ${pcap.packet_count} pkts`
        : "No capture loaded";
      speedSeg.sync((b) => Number(b.dataset.speed) === Number(pcap.speed || 1));
    }

    async function uploadPcapFile(file) {
      if (!file) return;
      const fd = new FormData();
      fd.append("file", file);
      try {
        const resp = await fetch("/api/pcap/upload", { method: "POST", body: fd });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Upload failed");
        lastTicksSig = "";
        syncPcapState(data.pcap);
        onPcapUpdated(data);
        toast(`Loaded ${data.pcap.filename} (${data.pcap.packet_count} packets).`, "success");
      } catch (err) {
        toast(err.message || "PCAP upload failed.", "error");
      }
    }

    async function loadDemoPcap() {
      try {
        const data = await apiPost("/api/pcap/demo", {});
        lastTicksSig = "";
        syncPcapState(data.pcap);
        onPcapUpdated(data);
        toast(`Loaded sample capture (${data.pcap.packet_count} packets).`, "success");
      } catch (err) {
        toast(err.message || "Could not load sample PCAP.", "error");
      }
    }

    els.pcapUploadBtn.addEventListener("click", () => els.pcapFileInput.click());
    els.pcapFileInput.addEventListener("change", async () => {
      const file = els.pcapFileInput.files && els.pcapFileInput.files[0];
      if (!file) return;
      try {
        await uploadPcapFile(file);
      } finally {
        els.pcapFileInput.value = "";
      }
    });

    els.pcapDemoBtn.addEventListener("click", loadDemoPcap);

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
      paintScrubberVisual(Number(els.pcapScrubber.value), lastDur);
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

    syncFilterVisibility();

    return {
      applyToControls,
      syncPcapState,
      syncPcapTicks,
      submitDsp,
      uploadPcapFile,
      loadDemoPcap,
      repositionAll() {
        methodSeg.reposition();
        speedSeg.reposition();
      },
    };
  }

  global.SpectralUI = {
    createSegmentedController,
    initBoardDropdown,
  };
  global.SpectralLab = { initLab };
})(window);
