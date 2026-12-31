/* Spectral NetGuard — Multi-View Workspace, Overview, Forensic PCAP, IPS & Audit Drawer */

(function (global) {
  "use strict";

  const VALID_VIEWS = ["overview", "lab", "flows", "pcap", "containment", "incidents"];

  const MODE_META = {
    monitor: { label: "Monitor", cls: "mode-monitor" },
    semi_auto: { label: "Semi-Auto", cls: "mode-semi" },
    armed_auto: { label: "Armed", cls: "mode-armed" },
  };

  const RING_CIRC = 2 * Math.PI * 32; // ~201.06

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const hh = Math.floor(s / 3600);
    const mm = Math.floor((s % 3600) / 60);
    const ss = s % 60;
    return [hh, mm, ss].map((n) => String(n).padStart(2, "0")).join(":");
  }

  function formatTtl(sec) {
    if (sec === null || sec === undefined) return "\u221e";
    const s = Math.max(0, Math.ceil(Number(sec) || 0));
    const m = Math.floor(s / 60);
    const r = s % 60;
    return `${m}:${String(r).padStart(2, "0")}`;
  }

  function formatTimecode(sec) {
    const s = Math.max(0, Number(sec) || 0);
    const m = Math.floor(s / 60);
    const rem = s - m * 60;
    const remStr = rem < 10 ? `0${rem.toFixed(1)}` : rem.toFixed(1);
    return `${String(m).padStart(2, "0")}:${remStr}`;
  }

  function backendLabel(c) {
    if (!c) return "Virtual IPS";
    if (c.backend === "nftables") return "nftables";
    if (c.backend === "iptables") return "iptables";
    if (c.dry_run && c.ingest_mode === "live") return "Virtual IPS (dry-run)";
    return "Virtual IPS";
  }

  function maskHostIp(raw) {
    const ip = String(raw || "").trim();
    if (!ip) return "";
    if (ip.includes(":")) {
      const parts = ip.split(":");
      const head = parts.slice(0, 2).join(":");
      const tail = parts[parts.length - 1] || "";
      const suffix = tail.length > 2 ? `\u2022\u2022${tail.slice(-2)}` : "\u2022\u2022";
      return `${head}:\u2022\u2022\u2022\u2022:${suffix}`;
    }
    const octets = ip.split(".");
    if (octets.length === 4) {
      return `${octets[0]}.${octets[1]}.\u2022\u2022\u2022.\u2022\u2022\u2022`;
    }
    return ip;
  }

  function auditBadge(entry) {
    const action = String(entry.action || "ALERT").toUpperCase();
    if (action === "SYSTEM" || action === "POLICY") return { label: "SYSTEM", cls: "badge-system" };
    if (action === "DROP") return { label: "DROP", cls: "badge-critical" };
    if (action === "SHAPE") return { label: "SHAPE", cls: "badge-shape" };
    if (action === "UNBLOCK") return { label: "UNBLOCK", cls: "badge-ok" };
    if (action === "DRY_RUN") return { label: "DRY_RUN", cls: "badge-ok" };
    if (action === "DETECT") return { label: "DETECT", cls: "badge-suspect" };
    if (action === "AUTO") {
      const sub = String(entry.rule_action || "DROP").toUpperCase();
      return { label: `AUTO\u00b7${sub}`, cls: sub === "SHAPE" ? "badge-shape" : "badge-critical" };
    }
    if (entry.outcome === "rejected") return { label: "ALERT", cls: "badge-suspect" };
    return { label: "ALERT", cls: "badge-critical" };
  }

  function flashClassForAudit(entry) {
    const a = String(entry.action || "").toUpperCase();
    const sub = String(entry.rule_action || "").toUpperCase();
    if (a === "SYSTEM" || a === "POLICY") return "row-flash-sys";
    if (a === "UNBLOCK" || a === "DRY_RUN") return "row-flash-ok";
    if (a === "SHAPE" || (a === "AUTO" && sub === "SHAPE")) return "row-flash-shape";
    return "row-flash-crit";
  }

  function init(ctx) {
    const $ = (id) => document.getElementById(id);

    const dom = {
      appShell: $("appShell"),
      railBackdrop: $("railBackdrop"),
      mobileNavBtn: $("mobileNavBtn"),
      railCloseBtn: $("railCloseBtn"),
      railCollapseBtn: $("railCollapseBtn"),
      railItems: Array.from(document.querySelectorAll(".rail-item[data-view]")),
      railModeTag: $("railModeTag"),
      railBackendTag: $("railBackendTag"),
      railUptime: $("railUptime"),
      viewTitle: $("viewTitle"),
      views: Array.from(document.querySelectorAll(".view[id^='view-']")),
      containModePill: $("containModePill"),
      // Overview
      ovPacketRate: $("ovPacketRate"),
      ovByteRate: $("ovByteRate"),
      ovSparkCanvas: $("ovSparkCanvas"),
      ovProtoTcp: $("ovProtoTcp"),
      ovProtoUdp: $("ovProtoUdp"),
      ovProtoIcmp: $("ovProtoIcmp"),
      ovProtoOther: $("ovProtoOther"),
      ovProtoReadout: $("ovProtoReadout"),
      ovSynLine: $("ovSynLine"),
      ovThreatCount: $("ovThreatCount"),
      ovThreatList: $("ovThreatList"),
      ovDropCount: $("ovDropCount"),
      ovShapeCount: $("ovShapeCount"),
      ovInterceptedCount: $("ovInterceptedCount"),
      ovFlowHealth: $("ovFlowHealth"),
      ovSummaryEmpty: $("ovSummaryEmpty"),
      ovStartSimBtn: $("ovStartSimBtn"),
      ovTestBtn: $("ovTestBtn"),
      ringMonitor: $("ringMonitor"),
      ringShape: $("ringShape"),
      ringDrop: $("ringDrop"),
      ringCenterPct: $("ringCenterPct"),
      ringLegendDrop: $("ringLegendDrop"),
      ringLegendShape: $("ringLegendShape"),
      ringLegendMon: $("ringLegendMon"),
      ovDefenseLog: $("ovDefenseLog"),
      ovBackend: $("ovBackend"),
      ovTtlSelect: $("ovTtlSelect"),
      ovAllowCount: $("ovAllowCount"),
      ovScale: $("ovScale"),
      ovReleaseAllBtn: $("ovReleaseAllBtn"),
      containModeOvGroup: document.querySelector('[data-seg-group="containModeOv"]'),
      // Containment view
      containModeMainGroup: document.querySelector('[data-seg-group="containModeMain"]'),
      manualActionGroup: document.querySelector('[data-seg-group="manualAction"]'),
      containModeBadge: $("containModeBadge"),
      releaseAllBtn: $("releaseAllBtn"),
      cmKpiDrops: $("cmKpiDrops"),
      cmKpiShapes: $("cmKpiShapes"),
      cmKpiIntercepted: $("cmKpiIntercepted"),
      cmKpiModeTtl: $("cmKpiModeTtl"),
      rulesCount: $("rulesCount"),
      rulesTableBody: $("rulesTableBody"),
      shapeRateInput: $("shapeRateInput"),
      ttlSelect: $("ttlSelect"),
      allowlistCount: $("allowlistCount"),
      whitelistChips: $("whitelistChips"),
      hostIfacesToggleBtn: $("hostIfacesToggleBtn"),
      hostIfacesPanel: $("hostIfacesPanel"),
      hostIfacesChips: $("hostIfacesChips"),
      hostIfacesUnmaskBtn: $("hostIfacesUnmaskBtn"),
      interceptStatsMeta: $("interceptStatsMeta"),
      interceptionBars: $("interceptionBars"),
      manualBlockSubmitBtn: $("manualBlockSubmitBtn"),
      // Incidents view
      auKpiTotal: $("auKpiTotal"),
      auKpiDrops: $("auKpiDrops"),
      auKpiShapes: $("auKpiShapes"),
      auKpiRollbacks: $("auKpiRollbacks"),
      auTimelineRange: $("auTimelineRange"),
      auditTimelineBar: $("auditTimelineBar"),
      auditFilterTabs: Array.from(document.querySelectorAll(".tab-chip[data-audit-filter]")),
      auditSearch: $("auditSearch"),
      auditTableBody: $("auditTableBody"),
      // Audit Drawer
      auditDrawerBackdrop: $("auditDrawerBackdrop"),
      auditDrawer: $("auditDrawer"),
      drawerTitle: $("drawerTitle"),
      drawerBody: $("drawerBody"),
      drawerCloseBtn: $("drawerCloseBtn"),
      drawerDismissBtn: $("drawerDismissBtn"),
      drawerRollbackBtn: $("drawerRollbackBtn"),
      drawerInspectBtn: $("drawerInspectBtn"),
      // PCAP view
      pcapDropzone: $("pcapDropzone"),
      pcapFileInput: $("pcapFileInput"),
      pcapLoadSampleBtn: $("pcapLoadSampleBtn"),
      pcapStepBackBtn: $("pcapStepBackBtn"),
      pcapViewPlayBtn: $("pcapViewPlayBtn"),
      pcapStepFwdBtn: $("pcapStepFwdBtn"),
      pcapViewSpeed: $("pcapViewSpeed"),
      pcapViewCur: $("pcapViewCur"),
      pcapViewDur: $("pcapViewDur"),
      pcapViewScrubber: $("pcapViewScrubber"),
      pcapDensityCanvas: $("pcapDensityCanvas"),
      pcapScrubberCard: $("pcapScrubberCard"),
      pcapSessionBody: $("pcapSessionBody"),
      pcapMetaFile: $("pcapMetaFile"),
      pcapMetaPackets: $("pcapMetaPackets"),
      pcapMetaDuration: $("pcapMetaDuration"),
      pcapMetaPosition: $("pcapMetaPosition"),
      pcapMetaSpeed: $("pcapMetaSpeed"),
      pcapMetaState: $("pcapMetaState"),
      pcapMarkerCount: $("pcapMarkerCount"),
      pcapMarkerList: $("pcapMarkerList"),
    };

    const sparkChart = dom.ovSparkCanvas
      ? new global.SpectralCharts.SparklineChart(dom.ovSparkCanvas)
      : null;
    const densityChart = dom.pcapDensityCanvas
      ? new global.SpectralCharts.DensityHistogramChart(dom.pcapDensityCanvas)
      : null;

    let currentView = "overview";
    let manualAction = "DROP";
    let auditFilter = "ALL";
    let auditSearch = "";
    let fullAuditCache = [];
    let renderedAuditEntries = [];
    let auditTimer = null;
    let releaseArmed = false;
    let releaseTimer = null;
    let hostIfacesExpanded = false;
    let hostIfacesUnmasked = false;
    let latestFrame = null;
    let isViewScrubbing = false;
    let drawerEntry = null;
    let lastDrawerTrigger = null;
    let defFlashSeeded = false;
    const seenDefIds = new Set();
    let incFlashSeeded = false;
    const seenIncIds = new Set();
    let threatFlashSeeded = false;
    const seenThreatIps = new Set();

    const sigs = {
      threats: "",
      defLog: "",
      rules: "",
      stdAllow: "",
      hostAllow: "",
      intercept: "",
      audit: "",
      timeline: "",
      markers: "",
    };

    // Rail collapse state (desktop) & off-canvas nav drawer (tablet/mobile)
    function applyRail(collapsed) {
      dom.appShell.dataset.rail = collapsed ? "collapsed" : "expanded";
      dom.railCollapseBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      dom.railCollapseBtn.setAttribute("aria-label", collapsed ? "Expand navigation" : "Collapse navigation");
      window.requestAnimationFrame(() => {
        repositionAll();
        if (ctx.onLayoutChanged) ctx.onLayoutChanged();
      });
    }

    function openMobileNav() {
      dom.appShell.dataset.drawer = "open";
      if (dom.railBackdrop) dom.railBackdrop.classList.add("open");
      if (dom.mobileNavBtn) dom.mobileNavBtn.setAttribute("aria-expanded", "true");
      if (dom.railCloseBtn) dom.railCloseBtn.focus();
    }

    function closeMobileNav() {
      dom.appShell.dataset.drawer = "closed";
      if (dom.railBackdrop) dom.railBackdrop.classList.remove("open");
      if (dom.mobileNavBtn) dom.mobileNavBtn.setAttribute("aria-expanded", "false");
    }

    if (dom.mobileNavBtn) dom.mobileNavBtn.addEventListener("click", () => {
      if (dom.appShell.dataset.drawer === "open") closeMobileNav();
      else openMobileNav();
    });
    if (dom.railCloseBtn) dom.railCloseBtn.addEventListener("click", closeMobileNav);
    if (dom.railBackdrop) dom.railBackdrop.addEventListener("click", closeMobileNav);

    const savedRail = localStorage.getItem("netguard-rail");
    const defaultCollapsed = savedRail ? savedRail === "collapsed" : window.innerWidth < 1500;
    applyRail(defaultCollapsed);

    dom.railCollapseBtn.addEventListener("click", () => {
      const next = dom.appShell.dataset.rail !== "collapsed";
      localStorage.setItem("netguard-rail", next ? "collapsed" : "expanded");
      applyRail(next);
    });

    // Mode segmented controllers
    async function setContainmentMode(mode) {
      try {
        await ctx.apiPost("/api/containment/mode", { mode });
        const meta = MODE_META[mode] || MODE_META.semi_auto;
        ctx.toast(`Containment mode set to ${meta.label}.`, "success");
        await ctx.fetchSnapshot();
        if (currentView === "incidents") refreshFullAudit();
      } catch (err) {
        ctx.toast(err.message, "error");
      }
    }

    const containModeOvSeg = global.SpectralUI.createSegmentedController(
      dom.containModeOvGroup,
      (btn) => setContainmentMode(btn.dataset.cmode)
    );
    const containModeMainSeg = global.SpectralUI.createSegmentedController(
      dom.containModeMainGroup,
      (btn) => setContainmentMode(btn.dataset.cmode)
    );
    const manualActionSeg = global.SpectralUI.createSegmentedController(
      dom.manualActionGroup,
      (btn) => {
        manualAction = btn.dataset.action === "SHAPE" ? "SHAPE" : "DROP";
        if (dom.manualBlockSubmitBtn) {
          dom.manualBlockSubmitBtn.textContent = manualAction === "SHAPE" ? "Shape IP" : "Drop IP";
        }
      }
    );

    function repositionAll() {
      containModeOvSeg.reposition();
      containModeMainSeg.reposition();
      manualActionSeg.reposition();
    }

    // Smooth Slide-Over Audit Drawer
    function closeDrawer() {
      drawerEntry = null;
      if (dom.auditDrawer.contains(document.activeElement) && document.activeElement.blur) {
        document.activeElement.blur();
      }
      if (lastDrawerTrigger && document.contains(lastDrawerTrigger) && lastDrawerTrigger.focus) {
        lastDrawerTrigger.focus();
      }
      lastDrawerTrigger = null;
      dom.auditDrawer.classList.remove("open");
      dom.auditDrawer.setAttribute("aria-hidden", "true");
      dom.auditDrawerBackdrop.classList.remove("open");
      dom.auditDrawerBackdrop.setAttribute("aria-hidden", "true");
    }

    function openDrawer(entry, triggerEl = null) {
      if (!entry) return;
      drawerEntry = entry;
      lastDrawerTrigger = triggerEl || document.activeElement;
      const badge = auditBadge(entry);
      const c = (latestFrame && latestFrame.containment) || {};
      const activeByIp = new Set((c.rules || []).map((r) => r.ip));
      const matchedFlow = (latestFrame && latestFrame.flows || []).find((f) => f.src_ip === entry.target_ip);
      const tsUtc = new Date((Number(entry.timestamp) || 0) * 1000).toISOString();

      dom.drawerTitle.textContent = `${badge.label} \u2014 ${entry.target_ip || "System"}`;
      dom.drawerBody.innerHTML = `
        <div class="drawer-badge-row">
          <span class="badge ${badge.cls}">${badge.label}</span>
          <span class="badge badge-neutral mono">${ctx.escapeHtml(entry.outcome || "recorded")}</span>
        </div>
        <dl class="drawer-kv-list">
          <div class="drawer-kv"><dt>Timestamp (Local)</dt><dd class="mono">${ctx.formatTime(entry.timestamp)}</dd></div>
          <div class="drawer-kv"><dt>Timestamp (UTC)</dt><dd class="mono">${ctx.escapeHtml(tsUtc)}</dd></div>
          <div class="drawer-kv"><dt>Target IP</dt><dd class="mono">${ctx.escapeHtml(entry.target_ip || "\u2014")}</dd></div>
          <div class="drawer-kv"><dt>Actor / Trigger</dt><dd class="mono">${ctx.escapeHtml(entry.triggered_by || "system")}</dd></div>
          <div class="drawer-kv"><dt>Backend</dt><dd class="mono">${ctx.escapeHtml(entry.backend || "virtual")}</dd></div>
          <div class="drawer-kv"><dt>Packets Intercepted</dt><dd class="mono">${Number(entry.packets_intercepted || 0).toLocaleString()}</dd></div>
          <div class="drawer-kv"><dt>TTL Remaining</dt><dd class="mono">${entry.ttl_remaining === null || entry.ttl_remaining === undefined ? "\u2014" : formatTtl(entry.ttl_remaining)}</dd></div>
        </dl>
        <div class="drawer-reason-box">
          <span class="eyebrow">Trigger Reason</span>
          <p>${ctx.escapeHtml(entry.reason || "No detail recorded.")}</p>
        </div>`;

      const canRollback = activeByIp.has(entry.target_ip);
      dom.drawerRollbackBtn.classList.toggle("hidden", !canRollback);
      dom.drawerRollbackBtn.dataset.ip = entry.target_ip || "";

      dom.drawerInspectBtn.classList.toggle("hidden", !matchedFlow);
      dom.drawerInspectBtn.dataset.flowId = matchedFlow ? matchedFlow.flow_id : "";

      dom.auditDrawerBackdrop.classList.add("open");
      dom.auditDrawerBackdrop.setAttribute("aria-hidden", "false");
      dom.auditDrawer.classList.add("open");
      dom.auditDrawer.setAttribute("aria-hidden", "false");
      dom.drawerCloseBtn.focus();
    }

    dom.drawerCloseBtn.addEventListener("click", closeDrawer);
    dom.drawerDismissBtn.addEventListener("click", closeDrawer);
    dom.auditDrawerBackdrop.addEventListener("click", closeDrawer);
    dom.drawerRollbackBtn.addEventListener("click", async () => {
      if (!dom.drawerRollbackBtn.dataset.ip) return;
      await rollbackIp(dom.drawerRollbackBtn.dataset.ip);
      closeDrawer();
    });
    dom.drawerInspectBtn.addEventListener("click", () => {
      const fid = dom.drawerInspectBtn.dataset.flowId;
      if (!fid) return;
      closeDrawer();
      ctx.selectFlow(fid);
      switchView("lab");
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (drawerEntry) closeDrawer();
        else if (dom.appShell.dataset.drawer === "open") closeMobileNav();
      }
    });

    // View switching
    function stopAuditPolling() {
      if (auditTimer) {
        window.clearInterval(auditTimer);
        auditTimer = null;
      }
    }

    async function refreshFullAudit() {
      try {
        const res = await ctx.apiGet("/api/containment/audit?format=json");
        if (res && Array.isArray(res.entries)) {
          fullAuditCache = res.entries;
          renderAuditSection(fullAuditCache);
        }
      } catch (_err) {
        /* keep cached entries on transient error */
      }
    }

    function switchView(name) {
      const target = VALID_VIEWS.includes(name) ? name : "overview";
      currentView = target;
      closeMobileNav();
      dom.views.forEach((v) => v.classList.toggle("active", v.id === `view-${target}`));
      dom.railItems.forEach((btn) => {
        const active = btn.dataset.view === target;
        btn.classList.toggle("active", active);
        if (active) btn.setAttribute("aria-current", "page");
        else btn.removeAttribute("aria-current");
      });
      const activeSection = $(`view-${target}`);
      if (activeSection && dom.viewTitle) {
        dom.viewTitle.textContent = activeSection.dataset.title || "Overview";
      }
      if (window.location.hash !== `#${target}`) {
        window.history.replaceState(null, "", `#${target}`);
      }
      stopAuditPolling();
      if (target === "incidents") {
        refreshFullAudit();
        auditTimer = window.setInterval(refreshFullAudit, 3000);
      }
      window.requestAnimationFrame(() => {
        repositionAll();
        if (target === "overview" && sparkChart) {
          sparkChart._syncSize();
          sparkChart.render();
        }
        if (target === "pcap" && densityChart) {
          densityChart._syncSize();
          densityChart.render();
        }
        if (ctx.onViewShown) ctx.onViewShown(target);
      });
    }

    dom.railItems.forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.addEventListener("click", (e) => {
      const goto = e.target.closest("[data-goto-view]");
      if (goto) switchView(goto.dataset.gotoView);
    });

    dom.containModePill.addEventListener("click", () => switchView("containment"));

    // Privacy-safe host interface reveal/mask toggles
    function renderHostIfaces(hostList) {
      const count = hostList.length;
      dom.hostIfacesToggleBtn.textContent = hostIfacesExpanded
        ? `Auto-detected Host Interfaces (${count}) \u2014 Hide`
        : `Auto-detected Host Interfaces (${count}) \u2014 Reveal`;
      dom.hostIfacesToggleBtn.setAttribute("aria-expanded", hostIfacesExpanded ? "true" : "false");
      dom.hostIfacesPanel.classList.toggle("hidden", !hostIfacesExpanded);
      dom.hostIfacesUnmaskBtn.textContent = hostIfacesUnmasked ? "Mask IPs" : "Show unmasked";
      if (!count) {
        dom.hostIfacesChips.innerHTML = `<span class="panel-meta">No external host interfaces detected.</span>`;
        return;
      }
      dom.hostIfacesChips.innerHTML = hostList
        .map((ip) => `<span class="cidr-chip">${ctx.escapeHtml(hostIfacesUnmasked ? ip : maskHostIp(ip))}</span>`)
        .join("");
    }

    dom.hostIfacesToggleBtn.addEventListener("click", () => {
      hostIfacesExpanded = !hostIfacesExpanded;
      sigs.hostAllow = "";
      if (latestFrame && latestFrame.containment) {
        renderHostIfaces(latestFrame.containment.host_interfaces || []);
      }
    });

    dom.hostIfacesUnmaskBtn.addEventListener("click", () => {
      hostIfacesUnmasked = !hostIfacesUnmasked;
      sigs.hostAllow = "";
      if (latestFrame && latestFrame.containment) {
        renderHostIfaces(latestFrame.containment.host_interfaces || []);
      }
    });

    // PCAP Forensic Dropzone & Controls
    if (dom.pcapDropzone) {
      dom.pcapDropzone.addEventListener("click", () => {
        if (dom.pcapFileInput) dom.pcapFileInput.click();
      });
      dom.pcapDropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          if (dom.pcapFileInput) dom.pcapFileInput.click();
        }
      });
      dom.pcapDropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dom.pcapDropzone.classList.add("drag-over");
      });
      dom.pcapDropzone.addEventListener("dragleave", () => {
        dom.pcapDropzone.classList.remove("drag-over");
      });
      dom.pcapDropzone.addEventListener("drop", async (e) => {
        e.preventDefault();
        dom.pcapDropzone.classList.remove("drag-over");
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (file && ctx.uploadPcapFile) await ctx.uploadPcapFile(file);
      });
    }

    if (dom.pcapLoadSampleBtn) {
      dom.pcapLoadSampleBtn.addEventListener("click", async () => {
        if (ctx.loadDemoPcap) await ctx.loadDemoPcap();
      });
    }

    async function pcapControl(action, value) {
      try {
        await ctx.apiPost("/api/pcap/control", value === undefined ? { action } : { action, value });
        await ctx.fetchSnapshot();
      } catch (err) {
        ctx.toast(err.message || "PCAP control failed.", "error");
      }
    }

    if (dom.pcapViewPlayBtn) {
      dom.pcapViewPlayBtn.addEventListener("click", () => {
        const playing = latestFrame && latestFrame.pcap && latestFrame.pcap.playing;
        pcapControl(playing ? "pause" : "play");
      });
    }
    if (dom.pcapStepBackBtn) {
      dom.pcapStepBackBtn.addEventListener("click", () => {
        const pos = Number((latestFrame && latestFrame.pcap && latestFrame.pcap.position_sec) || 0);
        pcapControl("seek", Math.max(0, pos - 5));
      });
    }
    if (dom.pcapStepFwdBtn) {
      dom.pcapStepFwdBtn.addEventListener("click", () => {
        const p = (latestFrame && latestFrame.pcap) || {};
        pcapControl("seek", Math.min(Number(p.duration_sec) || 60, (Number(p.position_sec) || 0) + 5));
      });
    }
    if (dom.pcapViewScrubber) {
      dom.pcapViewScrubber.addEventListener("pointerdown", () => { isViewScrubbing = true; });
      dom.pcapViewScrubber.addEventListener("input", () => {
        dom.pcapViewCur.textContent = formatTimecode(Number(dom.pcapViewScrubber.value));
      });
      dom.pcapViewScrubber.addEventListener("change", () => {
        isViewScrubbing = false;
        pcapControl("seek", Number(dom.pcapViewScrubber.value));
      });
    }

    // Containment Actions
    async function applyRule(ip, action, reason) {
      const verb = action === "SHAPE" ? "shape" : "drop";
      try {
        await ctx.apiPost(`/api/containment/${verb}`, { ip, reason: reason || `Operator ${verb}` });
        ctx.toast(`${action} applied to ${ip}.`, "success");
        await ctx.fetchSnapshot();
      } catch (err) {
        if (err.status === 403) ctx.toast(`Refused: protected allowlist (${ip})`, "error");
        else ctx.toast(err.message, "error");
      }
    }

    async function rollbackIp(ip) {
      try {
        await ctx.apiPost("/api/containment/rollback", { ip, reason: "Operator rollback" });
        ctx.toast(`Rolled back containment rule for ${ip}.`, "success");
        await ctx.fetchSnapshot();
        if (currentView === "incidents") refreshFullAudit();
      } catch (err) {
        ctx.toast(err.message, "error");
      }
    }

    async function runTest() {
      try {
        const res = await ctx.apiPost("/api/containment/test", {});
        const ok = res && res.result && res.result.ok;
        ctx.toast(
          ok
            ? "Containment self-test passed \u2014 DRY_RUN logged (198.51.100.250)"
            : "Containment self-test reported a failure \u2014 inspect audit log.",
          ok ? "success" : "error"
        );
        await ctx.fetchSnapshot();
        if (currentView === "incidents") refreshFullAudit();
      } catch (err) {
        ctx.toast(err.message, "error");
      }
    }

    async function updatePolicySetting(patch) {
      try {
        await ctx.apiPost("/api/containment/settings", patch);
        ctx.toast("Containment policy updated.", "success");
        await ctx.fetchSnapshot();
        if (currentView === "incidents") refreshFullAudit();
      } catch (err) {
        ctx.toast(err.message, "error");
      }
    }

    function resetReleaseBtns() {
      releaseArmed = false;
      if (releaseTimer) {
        window.clearTimeout(releaseTimer);
        releaseTimer = null;
      }
      if (dom.releaseAllBtn) dom.releaseAllBtn.textContent = "Release All";
      if (dom.ovReleaseAllBtn) dom.ovReleaseAllBtn.textContent = "Release All Rules";
    }

    async function handleReleaseAll(btn) {
      if (!releaseArmed) {
        releaseArmed = true;
        btn.textContent = "Confirm release all";
        releaseTimer = window.setTimeout(resetReleaseBtns, 3000);
        return;
      }
      resetReleaseBtns();
      try {
        const res = await ctx.apiPost("/api/containment/release_all", {});
        const n = res && res.result ? res.result.count : 0;
        ctx.toast(`Released ${n} containment rule${n === 1 ? "" : "s"}.`, "success");
        await ctx.fetchSnapshot();
        if (currentView === "incidents") refreshFullAudit();
      } catch (err) {
        ctx.toast(err.message, "error");
      }
    }

    if (dom.releaseAllBtn) dom.releaseAllBtn.addEventListener("click", () => handleReleaseAll(dom.releaseAllBtn));
    if (dom.ovReleaseAllBtn) dom.ovReleaseAllBtn.addEventListener("click", () => handleReleaseAll(dom.ovReleaseAllBtn));

    [dom.ovTtlSelect, dom.ttlSelect].forEach((sel) => {
      if (!sel) return;
      sel.addEventListener("change", () => updatePolicySetting({ auto_ttl_sec: Number(sel.value) }));
    });

    if (dom.shapeRateInput) {
      dom.shapeRateInput.addEventListener("change", () => {
        const val = Number(dom.shapeRateInput.value);
        if (Number.isFinite(val) && val >= 0.5) updatePolicySetting({ shape_rate_pps: val });
      });
    }

    if (dom.ovStartSimBtn) {
      dom.ovStartSimBtn.addEventListener("click", async () => {
        try {
          await ctx.apiPost("/api/mode", { mode: "sim" });
          await ctx.fetchSnapshot();
          ctx.toast("Switched to SIM mode.", "success");
        } catch (err) {
          ctx.toast(err.message, "error");
        }
      });
    }
    if (dom.ovTestBtn) dom.ovTestBtn.addEventListener("click", runTest);

    // Delegated clicks
    dom.ovThreatList.addEventListener("click", (e) => {
      const dropBtn = e.target.closest(".js-ov-drop");
      if (dropBtn) {
        e.stopPropagation();
        if (ctx.requiresSafetyLatch()) ctx.armLatchForIp(dropBtn.dataset.ip, "DROP");
        else applyRule(dropBtn.dataset.ip, "DROP", dropBtn.dataset.reason);
        return;
      }
      const shapeBtn = e.target.closest(".js-ov-shape");
      if (shapeBtn) {
        e.stopPropagation();
        if (ctx.requiresSafetyLatch()) ctx.armLatchForIp(shapeBtn.dataset.ip, "SHAPE");
        else applyRule(shapeBtn.dataset.ip, "SHAPE", shapeBtn.dataset.reason);
        return;
      }
      const unbBtn = e.target.closest(".js-ov-unblock");
      if (unbBtn) {
        e.stopPropagation();
        rollbackIp(unbBtn.dataset.ip);
        return;
      }
      const row = e.target.closest("li.threat-row[data-flow-id]");
      if (row && row.dataset.flowId) {
        ctx.selectFlow(row.dataset.flowId);
        switchView("lab");
      }
    });

    dom.ovThreatList.addEventListener("keydown", (e) => {
      if ((e.key !== "Enter" && e.key !== " ") || e.target.closest("button")) return;
      const row = e.target.closest("li.threat-row[data-flow-id]");
      if (row && row.dataset.flowId) {
        e.preventDefault();
        ctx.selectFlow(row.dataset.flowId);
        switchView("lab");
      }
    });

    dom.ovDefenseLog.addEventListener("click", (e) => {
      const rb = e.target.closest(".js-rb");
      if (rb) rollbackIp(rb.dataset.ip);
    });

    dom.rulesTableBody.addEventListener("click", (e) => {
      const rb = e.target.closest(".js-rb");
      if (rb) rollbackIp(rb.dataset.ip);
    });

    dom.pcapMarkerList.addEventListener("click", (e) => {
      const row = e.target.closest("[data-flow-id]");
      if (row && row.dataset.flowId) {
        ctx.selectFlow(row.dataset.flowId);
        switchView("lab");
      }
    });

    dom.auditTableBody.addEventListener("click", (e) => {
      const row = e.target.closest("tr[data-audit-id]");
      if (!row) return;
      const id = Number(row.dataset.auditId);
      const entry = renderedAuditEntries.find((x) => Number(x.id) === id);
      if (entry) openDrawer(entry, row);
    });

    dom.auditTableBody.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const row = e.target.closest("tr[data-audit-id]");
      if (!row) return;
      e.preventDefault();
      const id = Number(row.dataset.auditId);
      const entry = renderedAuditEntries.find((x) => Number(x.id) === id);
      if (entry) openDrawer(entry, row);
    });

    dom.auditFilterTabs.forEach((chip) => {
      chip.addEventListener("click", () => {
        auditFilter = chip.dataset.auditFilter || "ALL";
        dom.auditFilterTabs.forEach((c) => {
          const active = c === chip;
          c.classList.toggle("active", active);
          c.setAttribute("aria-selected", active ? "true" : "false");
        });
        renderAuditSection(fullAuditCache.length ? fullAuditCache : ((latestFrame && latestFrame.containment && latestFrame.containment.audit_log) || []));
      });
    });

    dom.auditSearch.addEventListener("input", () => {
      auditSearch = dom.auditSearch.value.trim().toLowerCase();
      renderAuditSection(fullAuditCache.length ? fullAuditCache : ((latestFrame && latestFrame.containment && latestFrame.containment.audit_log) || []));
    });

    // Render Overview
    function renderOverview(frame) {
      const c = frame.containment || {};
      const ov = frame.overview || {};
      const k = frame.kpis || {};
      const rules = c.rules || [];
      const activeByIp = new Map(rules.map((r) => [r.ip, r]));
      const mode = c.mode || "semi_auto";
      const latch = ctx.requiresSafetyLatch();

      // Card 1: Traffic & Signal Telemetry
      dom.ovPacketRate.textContent = Number(k.packet_rate || 0).toFixed(1);
      dom.ovByteRate.textContent = ctx.formatBytes(k.byte_rate || 0);
      if (sparkChart && Array.isArray(ov.sparkline)) sparkChart.setData(ov.sparkline);

      const mix = ov.protocol_mix || { TCP: 0, UDP: 0, ICMP: 0, OTHER: 0 };
      const totalMix = Math.max(1, (mix.TCP || 0) + (mix.UDP || 0) + (mix.ICMP || 0) + (mix.OTHER || 0));
      const pTcp = Math.round(((mix.TCP || 0) / totalMix) * 100);
      const pUdp = Math.round(((mix.UDP || 0) / totalMix) * 100);
      const pIcmp = Math.round(((mix.ICMP || 0) / totalMix) * 100);
      const pOther = Math.max(0, 100 - pTcp - pUdp - pIcmp);
      dom.ovProtoTcp.style.width = `${pTcp}%`;
      dom.ovProtoUdp.style.width = `${pUdp}%`;
      dom.ovProtoIcmp.style.width = `${pIcmp}%`;
      dom.ovProtoOther.style.width = `${pOther}%`;
      dom.ovProtoReadout.innerHTML =
        `<span><span class="meter-dot proto-tcp-dot"></span>TCP ${pTcp}%</span>` +
        `<span><span class="meter-dot proto-udp-dot"></span>UDP ${pUdp}%</span>` +
        `<span><span class="meter-dot proto-icmp-dot"></span>ICMP ${pIcmp}%</span>` +
        `<span><span class="meter-dot proto-other-dot"></span>Other ${pOther}%</span>`;
      dom.ovSynLine.textContent = `SYN-only ${ov.syn_only || 0} \u00b7 SYN-ACK ${ov.syn_ack || 0} \u00b7 ratio ${Number(ov.syn_ack_ratio || 0).toFixed(1)}\u00d7`;

      // Card 2: Active Threats & Mitigations (up to 6 compact rows with P-Score mini-bar)
      const byIp = new Map();
      const prio = { critical: 2, warning: 1, normal: 0 };
      (frame.flows || []).forEach((f) => {
        if (f.severity !== "critical" && f.severity !== "warning" && !f.containment_action) return;
        const prev = byIp.get(f.src_ip);
        if (!prev || (prio[f.severity] || 0) > (prio[prev.severity] || 0) || f.p_score > prev.p_score) {
          byIp.set(f.src_ip, f);
        }
      });

      const items = [];
      byIp.forEach((f) => items.push({ ip: f.src_ip, flow: f, rule: activeByIp.get(f.src_ip) || null }));
      rules.forEach((r) => {
        if (!byIp.has(r.ip)) items.push({ ip: r.ip, flow: null, rule: r });
      });
      items.sort((a, b) => {
        const pa = a.flow ? (prio[a.flow.severity] || 0) : 2;
        const pb = b.flow ? (prio[b.flow.severity] || 0) : 2;
        if (pb !== pa) return pb - pa;
        const sa = a.flow ? Math.max(a.flow.p_score || 0, a.flow.ddos_score || 0) : 0;
        const sb = b.flow ? Math.max(b.flow.p_score || 0, b.flow.ddos_score || 0) : 0;
        return sb - sa;
      });
      const shown = items.slice(0, 6);
      dom.ovThreatCount.textContent = String(items.length);

      const tSig = JSON.stringify({
        mode,
        latch,
        rows: shown.map((x) => [
          x.ip,
          x.flow ? x.flow.classification : "RULE",
          x.flow ? x.flow.severity : "",
          x.rule ? x.rule.action : "",
        ]),
      });
      const newThreatIps = new Set();
      if (!threatFlashSeeded && shown.length) {
        shown.forEach((x) => seenThreatIps.add(x.ip));
        threatFlashSeeded = true;
      } else if (threatFlashSeeded) {
        shown.forEach((x) => {
          if (!seenThreatIps.has(x.ip)) {
            seenThreatIps.add(x.ip);
            newThreatIps.add(x.ip);
          }
        });
      }
      if (tSig !== sigs.threats) {
        sigs.threats = tSig;
        if (!shown.length) {
          dom.ovThreatList.innerHTML = `<li class="empty-state">No flagged threats or active rules.</li>`;
        } else {
          dom.ovThreatList.innerHTML = shown
            .map(({ ip, flow, rule }) => {
              let typeLabel = "Rule";
              let typeCls = "badge-system";
              let pVal = 0;
              let barCls = "";
              let metric = "No live flow";
              if (flow) {
                pVal = Math.min(100, Math.max(0, Number(flow.p_score) || 0));
                if (flow.classification === "DDOS_SYN_FLOOD") {
                  typeLabel = "SYN Flood";
                  typeCls = "badge-critical";
                  barCls = "critical";
                  pVal = Math.max(pVal, Math.min(100, Number(flow.ddos_score) || 85));
                  metric = `SYN ${flow.flags.syn_rate_active.toFixed(1)}/s`;
                } else if (flow.classification === "C2_BEACON") {
                  typeLabel = "C2 Beacon";
                  typeCls = "badge-critical";
                  barCls = "critical";
                  metric = `f0=${flow.dominant_freq.toFixed(2)} Hz`;
                } else if (flow.classification === "BEACON_SUSPECT") {
                  typeLabel = "Suspect";
                  typeCls = "badge-suspect";
                  barCls = "suspect";
                  metric = `f0=${flow.dominant_freq.toFixed(2)} Hz`;
                } else {
                  typeLabel = "Normal";
                  typeCls = "badge-normal";
                  metric = `f0=${flow.dominant_freq.toFixed(2)} Hz`;
                }
              } else if (rule) {
                barCls = rule.action === "SHAPE" ? "shape" : "critical";
                pVal = 100;
                metric = `${rule.packets_intercepted} intercepted`;
              }

              let statusPill = `<span class="badge badge-critical">FLAGGED</span>`;
              if (rule && rule.action === "DROP") statusPill = `<span class="badge badge-ok">CONTAINED</span>`;
              else if (rule && rule.action === "SHAPE") statusPill = `<span class="badge badge-shape">SHAPED</span>`;
              else if (flow && flow.severity === "warning") statusPill = `<span class="badge badge-suspect">SUSPECT</span>`;

              let actionsHtml;
              if (rule) {
                actionsHtml = `<button type="button" class="btn btn-sm js-ov-unblock" data-ip="${ctx.escapeHtml(ip)}">Rollback</button>`;
              } else if (mode === "monitor") {
                actionsHtml = `<span class="panel-meta">Monitor only</span>`;
              } else {
                const reasonAttr = ctx.escapeHtml(flow ? `${typeLabel} (P=${pVal.toFixed(0)})` : "Manual containment");
                actionsHtml =
                  `<button type="button" class="btn btn-sm btn-danger js-ov-drop" data-ip="${ctx.escapeHtml(ip)}" data-reason="${reasonAttr}">${latch ? "Arm Drop" : "Drop"}</button>` +
                  `<button type="button" class="btn btn-sm js-ov-shape" data-ip="${ctx.escapeHtml(ip)}" data-reason="${reasonAttr}">${latch ? "Arm Shape" : "Shape"}</button>`;
              }

              const flashCls = newThreatIps.has(ip)
                ? (flow && flow.severity === "warning" ? " row-flash-suspect" : " row-flash-crit")
                : "";
              const fid = flow ? `data-flow-id="${ctx.escapeHtml(flow.flow_id)}" tabindex="0"` : "";
              return `
                <li class="threat-row${flow ? " clickable" : ""}${flashCls}" data-ip="${ctx.escapeHtml(ip)}" ${fid}>
                  <div class="threat-top">
                    <span class="mono threat-ip">${ctx.escapeHtml(ip)}</span>
                    <span class="badge ${typeCls}">${typeLabel}</span>
                    ${statusPill}
                  </div>
                  <div class="threat-bottom">
                    <div class="threat-metric-wrap">
                      <div class="pscore-track"><div class="pscore-fill ${barCls}" style="width:${pVal.toFixed(0)}%"></div></div>
                      <span class="panel-meta mono js-ov-metric">P=${pVal.toFixed(0)} \u00b7 ${metric}</span>
                    </div>
                    <div class="threat-actions">${actionsHtml}</div>
                  </div>
                </li>`;
            })
            .join("");
        }
      } else {
        const metricNodes = new Map();
        dom.ovThreatList.querySelectorAll("li.threat-row[data-ip]").forEach((node) => {
          const m = node.querySelector(".js-ov-metric");
          const bar = node.querySelector(".pscore-fill");
          if (m) metricNodes.set(node.dataset.ip, { m, bar });
        });
        shown.forEach(({ ip, flow, rule }) => {
          const ref = metricNodes.get(ip);
          if (!ref) return;
          if (flow) {
            const pVal = flow.classification === "DDOS_SYN_FLOOD"
              ? Math.max(flow.p_score || 0, Math.min(100, flow.ddos_score || 85))
              : Math.min(100, Math.max(0, flow.p_score || 0));
            const extra = flow.classification === "DDOS_SYN_FLOOD"
              ? `SYN ${flow.flags.syn_rate_active.toFixed(1)}/s`
              : `f0=${flow.dominant_freq.toFixed(2)} Hz`;
            ref.m.textContent = `P=${pVal.toFixed(0)} \u00b7 ${extra}`;
            if (ref.bar) ref.bar.style.width = `${pVal.toFixed(0)}%`;
          } else if (rule) {
            ref.m.textContent = `P=100 \u00b7 ${rule.packets_intercepted} intercepted`;
          }
        });
      }

      // Card 3: Containment & Findings + SVG Enforcement Ring
      const dropCount = rules.filter((r) => r.action === "DROP").length;
      const shapeCount = rules.filter((r) => r.action === "SHAPE").length;
      const stats = c.stats || { packets_dropped: 0, packets_shaped: 0 };
      const interceptedTotal = (stats.packets_dropped || 0) + (stats.packets_shaped || 0);
      const fh = ov.flow_health || { total: 0, flagged: 0, normal: 0 };
      const pct = fh.total > 0 ? Math.round((fh.flagged / fh.total) * 100) : 0;

      dom.ovDropCount.textContent = String(dropCount);
      dom.ovShapeCount.textContent = String(shapeCount);
      dom.ovInterceptedCount.textContent = interceptedTotal.toLocaleString();
      dom.ovFlowHealth.textContent = `${fh.flagged} / ${fh.total} (${pct}%)`;

      const monCount = Math.max(0, fh.total - dropCount - shapeCount);
      const ringTot = Math.max(1, dropCount + shapeCount + monCount);
      const dropLen = (dropCount / ringTot) * RING_CIRC;
      const shapeLen = (shapeCount / ringTot) * RING_CIRC;
      const monLen = Math.max(0, RING_CIRC - dropLen - shapeLen);
      dom.ringDrop.setAttribute("stroke-dasharray", `${dropLen.toFixed(2)} ${RING_CIRC.toFixed(2)}`);
      dom.ringDrop.setAttribute("stroke-dashoffset", "0");
      dom.ringShape.setAttribute("stroke-dasharray", `${shapeLen.toFixed(2)} ${RING_CIRC.toFixed(2)}`);
      dom.ringShape.setAttribute("stroke-dashoffset", `${(-dropLen).toFixed(2)}`);
      dom.ringMonitor.setAttribute("stroke-dasharray", `${monLen.toFixed(2)} ${RING_CIRC.toFixed(2)}`);
      dom.ringMonitor.setAttribute("stroke-dashoffset", `${(-(dropLen + shapeLen)).toFixed(2)}`);
      dom.ringCenterPct.textContent = `${dropCount + shapeCount}`;
      dom.ringLegendDrop.textContent = String(dropCount);
      dom.ringLegendShape.textContent = String(shapeCount);
      dom.ringLegendMon.textContent = String(monCount);

      const hasCrit = (frame.flows || []).some((f) => f.severity === "critical");
      dom.ovSummaryEmpty.classList.toggle("hidden", hasCrit || rules.length > 0);

      // Bottom Left: Defense Log (up to 14 rows, one-shot flash on newly prepended IDs only)
      const logEntries = (c.audit_log || []).slice(0, 14);
      const newDefIds = new Set();
      if (!defFlashSeeded && logEntries.length) {
        logEntries.forEach((e) => seenDefIds.add(e.id));
        defFlashSeeded = true;
      } else if (defFlashSeeded) {
        logEntries.forEach((e) => {
          if (!seenDefIds.has(e.id)) {
            seenDefIds.add(e.id);
            newDefIds.add(e.id);
          }
        });
      }
      const logSig = JSON.stringify(logEntries.map((e) => [e.id, e.action, e.target_ip, activeByIp.has(e.target_ip)]));
      if (logSig !== sigs.defLog) {
        sigs.defLog = logSig;
        if (!logEntries.length) {
          dom.ovDefenseLog.innerHTML = `<li class="empty-state">No containment events recorded yet.</li>`;
        } else {
          dom.ovDefenseLog.innerHTML = logEntries
            .map((e) => {
              const badge = auditBadge(e);
              const canRb = activeByIp.has(e.target_ip) && (e.action === "DROP" || e.action === "SHAPE" || e.action === "AUTO");
              const flashCls = newDefIds.has(e.id) ? ` ${flashClassForAudit(e)}` : "";
              return `
                <li class="defense-row${flashCls}">
                  <span class="panel-meta mono">${ctx.formatTime(e.timestamp)}</span>
                  <span class="badge ${badge.cls}">${badge.label}</span>
                  <span class="mono defense-ip">${ctx.escapeHtml(e.target_ip || "-")}</span>
                  <span class="defense-reason">${ctx.escapeHtml(e.reason || "")}</span>
                  <span class="panel-meta mono">${ctx.escapeHtml(e.backend || "")}</span>
                  <span class="panel-meta mono num">${e.packets_intercepted || 0}</span>
                  <span class="defense-rb">${canRb ? `<button type="button" class="btn btn-sm js-rb" data-ip="${ctx.escapeHtml(e.target_ip)}">Rollback</button>` : ""}</span>
                </li>`;
            })
            .join("");
        }
      }

      // Bottom Right: Engine Status
      containModeOvSeg.sync((b) => b.dataset.cmode === mode);
      dom.ovBackend.textContent = backendLabel(c);
      if (document.activeElement !== dom.ovTtlSelect) {
        dom.ovTtlSelect.value = String(Math.round(c.auto_ttl_sec || 0));
      }
      dom.ovAllowCount.textContent = `${c.allowlist_count || 0} entries`;
      const winSec = frame.dsp_config ? Number(frame.dsp_config.window_sec) : 60;
      dom.ovScale.textContent = winSec >= 240 ? `${winSec}s Macro` : `${winSec}s Micro`;
    }

    // Render Active Containment View
    function renderContainmentView(frame) {
      const c = frame.containment || {};
      const rules = c.rules || [];
      const mode = c.mode || "semi_auto";
      const stats = c.stats || { packets_inspected: 0, packets_dropped: 0, packets_shaped: 0 };
      const dropCount = rules.filter((r) => r.action === "DROP").length;
      const shapeCount = rules.filter((r) => r.action === "SHAPE").length;
      const interceptedTotal = (stats.packets_dropped || 0) + (stats.packets_shaped || 0);
      const ttlLabel = Number(c.auto_ttl_sec || 0) > 0 ? `${Math.round(c.auto_ttl_sec)}s` : "Never";
      const modeLabel = (MODE_META[mode] || MODE_META.semi_auto).label;

      containModeMainSeg.sync((b) => b.dataset.cmode === mode);
      const liveBackend = c.backend && c.backend !== "virtual";
      dom.containModeBadge.textContent = liveBackend
        ? `LIVE ${c.backend.toUpperCase()}`
        : (frame.mode === "live" ? "LIVE \u00b7 DRY-RUN" : "SIMULATION");
      dom.containModeBadge.className = `badge ${ctx.requiresSafetyLatch() ? "badge-critical" : "badge-ok"}`;

      // 4-KPI Summary Strip
      dom.cmKpiDrops.textContent = String(dropCount);
      dom.cmKpiShapes.textContent = String(shapeCount);
      dom.cmKpiIntercepted.textContent = interceptedTotal.toLocaleString();
      dom.cmKpiModeTtl.textContent = `${modeLabel} \u00b7 ${ttlLabel}`;

      // Active Rules Table
      dom.rulesCount.textContent = `${rules.length} active`;
      const refNow = Number(frame.timestamp) || Date.now() / 1000;
      const rSig = JSON.stringify(rules.map((r) => [r.ip, r.action, r.reason, r.backend, r.packets_intercepted, r.expires_at ? Math.round(r.expires_at - refNow) : null]));
      if (rSig !== sigs.rules) {
        sigs.rules = rSig;
        if (!rules.length) {
          dom.rulesTableBody.innerHTML = `<tr><td colspan="8" class="empty-state">No active containment rules.</td></tr>`;
        } else {
          dom.rulesTableBody.innerHTML = rules
            .map((r) => {
              const ttl = r.expires_at !== null && r.expires_at !== undefined ? formatTtl(r.expires_at - refNow) : "\u221e";
              const actCls = r.action === "SHAPE" ? "badge-shape" : "badge-critical";
              return `
                <tr>
                  <td class="mono">${ctx.escapeHtml(r.ip)}</td>
                  <td><span class="badge ${actCls}">${ctx.escapeHtml(r.action)}</span></td>
                  <td class="reason-cell">${ctx.escapeHtml(r.reason || "")}</td>
                  <td class="mono">${ctx.escapeHtml(r.backend || "")}</td>
                  <td class="num mono">${ctx.formatTime(r.created_at)}</td>
                  <td class="num mono">${ttl}</td>
                  <td class="num mono">${(r.packets_intercepted || 0).toLocaleString()}</td>
                  <td class="num"><button type="button" class="btn btn-sm js-rb" data-ip="${ctx.escapeHtml(r.ip)}">Rollback</button></td>
                </tr>`;
            })
            .join("");
        }
      }

      if (document.activeElement !== dom.shapeRateInput) dom.shapeRateInput.value = String(c.shape_rate_pps || 5);
      if (document.activeElement !== dom.ttlSelect) dom.ttlSelect.value = String(Math.round(c.auto_ttl_sec || 0));

      // Privacy-Safe Split Allowlist
      const stdAllow = c.standard_allowlist || c.protected_cidrs || [];
      const hostList = c.host_interfaces || [];
      dom.allowlistCount.textContent = String(c.allowlist_count || (stdAllow.length + hostList.length));
      const stdSig = stdAllow.join("|");
      if (stdSig !== sigs.stdAllow) {
        sigs.stdAllow = stdSig;
        dom.whitelistChips.innerHTML = stdAllow.map((item) => `<span class="cidr-chip">${ctx.escapeHtml(item)}</span>`).join("");
      }
      const hostSig = `${hostIfacesExpanded}|${hostIfacesUnmasked}|${hostList.join("|")}`;
      if (hostSig !== sigs.hostAllow) {
        sigs.hostAllow = hostSig;
        renderHostIfaces(hostList);
      }

      // Interception Activity Card (Fix #1: unified inspected count across header & KPI card)
      const inspectedCount = Number(stats.packets_inspected || 0);
      const droppedCount = Number(stats.packets_dropped || 0);
      const shapedCount = Number(stats.packets_shaped || 0);
      dom.interceptStatsMeta.textContent = `${inspectedCount.toLocaleString()} inspected`;
      const iSig = JSON.stringify([rules.length > 0, droppedCount, shapedCount, rules.map((r) => [r.ip, r.action, r.packets_intercepted])]);
      if (iSig !== sigs.intercept) {
        sigs.intercept = iSig;
        if (!rules.length) {
          dom.interceptionBars.innerHTML = `
            <div class="intercept-empty-grid">
              <div class="intercept-stat"><span class="kpi-label">Inspected</span><span class="mono intercept-stat-val js-intercept-inspected">${inspectedCount.toLocaleString()}</span></div>
              <div class="intercept-stat"><span class="kpi-label">Total Dropped</span><span class="mono intercept-stat-val text-crit">${droppedCount.toLocaleString()}</span></div>
              <div class="intercept-stat"><span class="kpi-label">Total Shaped</span><span class="mono intercept-stat-val text-shape">${shapedCount.toLocaleString()}</span></div>
              <div class="intercept-stat"><span class="kpi-label">Backend</span><span class="mono intercept-stat-val text-ok">${ctx.escapeHtml(backendLabel(c))}</span></div>
            </div>`;
        } else {
          const sumRule = Math.max(1, rules.reduce((acc, r) => acc + (r.packets_intercepted || 0), 0));
          dom.interceptionBars.innerHTML = rules
            .map((r) => {
              const count = r.packets_intercepted || 0;
              const share = Math.round((count / sumRule) * 100);
              const fillCls = r.action === "SHAPE" ? "shape" : "critical";
              return `
                <div class="intercept-row">
                  <span class="mono intercept-ip">${ctx.escapeHtml(r.ip)}</span>
                  <span class="badge ${r.action === "SHAPE" ? "badge-shape" : "badge-critical"}">${ctx.escapeHtml(r.action)}</span>
                  <div class="intercept-track"><div class="intercept-fill ${fillCls}" style="width:${Math.max(count > 0 ? 4 : 0, share)}%"></div></div>
                  <span class="mono intercept-count">${count.toLocaleString()} pkts (${share}%)</span>
                </div>`;
            })
            .join("");
        }
      } else {
        const liveInspEl = dom.interceptionBars.querySelector(".js-intercept-inspected");
        if (liveInspEl) liveInspEl.textContent = inspectedCount.toLocaleString();
      }
    }

    // Render Incidents & Audit Log (KPIs + 24-bucket Timeline + Table)
    function renderAuditSection(entries) {
      const all = entries || [];
      let drops = 0;
      let shapes = 0;
      let rollbacks = 0;
      all.forEach((e) => {
        const a = String(e.action || "").toUpperCase();
        const sub = String(e.rule_action || "").toUpperCase();
        if (a === "DROP" || (a === "AUTO" && sub === "DROP")) drops++;
        else if (a === "SHAPE" || (a === "AUTO" && sub === "SHAPE")) shapes++;
        else if (a === "UNBLOCK") rollbacks++;
      });
      dom.auKpiTotal.textContent = String(all.length);
      dom.auKpiDrops.textContent = String(drops);
      dom.auKpiShapes.textContent = String(shapes);
      dom.auKpiRollbacks.textContent = String(rollbacks);

      // Event Frequency Timeline Strip (24 buckets)
      const tlSig = JSON.stringify([all.length, all.length ? all[0].id : 0]);
      if (tlSig !== sigs.timeline) {
        sigs.timeline = tlSig;
        if (!all.length) {
          dom.auTimelineRange.textContent = "No events";
          dom.auditTimelineBar.innerHTML = `<span class="panel-meta">Events will populate the frequency strip as traffic is analyzed.</span>`;
        } else {
          const times = all.map((e) => Number(e.timestamp) || 0);
          const minT = Math.min(...times);
          const maxT = Math.max(...times);
          const span = Math.max(10, maxT - minT);
          const n = 24;
          const buckets = Array.from({ length: n }, () => ({ count: 0, prio: 0, cls: "tl-sys" }));
          all.forEach((e) => {
            const t = Number(e.timestamp) || minT;
            const bi = Math.min(n - 1, Math.max(0, Math.floor(((t - minT) / span) * n)));
            buckets[bi].count++;
            const a = String(e.action || "").toUpperCase();
            const sub = String(e.rule_action || "").toUpperCase();
            let pr = 1;
            let cl = "tl-sys";
            if (a === "UNBLOCK" || a === "DRY_RUN") { pr = 2; cl = "tl-ok"; }
            if (a === "SHAPE" || (a === "AUTO" && sub === "SHAPE")) { pr = 3; cl = "tl-shape"; }
            if (a === "DROP" || a === "ALERT" || (a === "AUTO" && sub === "DROP")) { pr = 4; cl = "tl-crit"; }
            if (pr >= buckets[bi].prio) { buckets[bi].prio = pr; buckets[bi].cls = cl; }
          });
          const maxC = Math.max(1, ...buckets.map((b) => b.count));
          dom.auTimelineRange.textContent = `${ctx.formatTime(minT)} \u2192 ${ctx.formatTime(maxT)}`;
          dom.auditTimelineBar.innerHTML = buckets
            .map((b) => {
              const h = b.count > 0 ? Math.max(18, Math.round((b.count / maxC) * 100)) : 6;
              return `<div class="tl-bucket ${b.count > 0 ? b.cls : "tl-empty"}" style="height:${h}%" title="${b.count} event${b.count === 1 ? "" : "s"}"></div>`;
            })
            .join("");
        }
      }

      const filtered = all.filter((e) => {
        if (auditFilter !== "ALL" && String(e.action || "").toUpperCase() !== auditFilter) return false;
        if (auditSearch) {
          const hay = `${e.target_ip || ""} ${e.reason || ""} ${e.backend || ""} ${e.triggered_by || ""}`.toLowerCase();
          if (!hay.includes(auditSearch)) return false;
        }
        return true;
      }).slice(0, 200);

      const newIncIds = new Set();
      if (!incFlashSeeded && all.length) {
        all.forEach((e) => seenIncIds.add(e.id));
        incFlashSeeded = true;
      } else if (incFlashSeeded) {
        all.forEach((e) => {
          if (!seenIncIds.has(e.id)) {
            seenIncIds.add(e.id);
            newIncIds.add(e.id);
          }
        });
      }

      renderedAuditEntries = filtered;
      const sig = JSON.stringify(filtered.map((e) => [e.id, e.packets_intercepted]));
      if (sig === sigs.audit) return;
      sigs.audit = sig;

      if (!filtered.length) {
        dom.auditTableBody.innerHTML = `<tr><td colspan="8" class="empty-state">No audit events match the active filter.</td></tr>`;
        return;
      }

      dom.auditTableBody.innerHTML = filtered
        .map((e) => {
          const badge = auditBadge(e);
          const flashCls = newIncIds.has(e.id) ? ` ${flashClassForAudit(e)}` : "";
          return `
            <tr data-audit-id="${e.id}" tabindex="0" class="audit-row${flashCls}">
              <td class="mono">${ctx.formatTime(e.timestamp)}</td>
              <td><span class="badge ${badge.cls}">${badge.label}</span></td>
              <td class="mono">${ctx.escapeHtml(e.target_ip || "-")}</td>
              <td class="reason-cell">${ctx.escapeHtml(e.reason || "")}</td>
              <td class="mono">${ctx.escapeHtml(e.backend || "")}</td>
              <td class="num mono">${e.packets_intercepted || 0}</td>
              <td class="num mono">${e.ttl_remaining === null || e.ttl_remaining === undefined ? "\u2014" : formatTtl(e.ttl_remaining)}</td>
              <td class="mono">${ctx.escapeHtml(e.triggered_by || "")}</td>
            </tr>`;
        })
        .join("");
    }

    // Render PCAP Replay Forensic View (Fix #3: strictly scoped to loaded PCAP capture)
    function renderPcapView(frame) {
      const p = frame.pcap || {};
      const loaded = Boolean(p.loaded);
      const pcapActive = loaded && frame.mode === "pcap";
      const dur = Math.max(1, Number(p.duration_sec) || 60);
      const pos = Math.max(0, Math.min(dur, Number(p.position_sec) || 0));

      if (dom.pcapScrubberCard) dom.pcapScrubberCard.classList.toggle("pcap-empty-state", !loaded);
      dom.pcapSessionBody.classList.toggle("hidden", !loaded);
      dom.pcapViewPlayBtn.textContent = p.playing ? "Pause" : "Play";
      dom.pcapViewPlayBtn.disabled = !pcapActive;
      dom.pcapStepBackBtn.disabled = !pcapActive;
      dom.pcapStepFwdBtn.disabled = !pcapActive;
      dom.pcapViewScrubber.disabled = !pcapActive;
      dom.pcapViewScrubber.max = String(dur);
      if (!isViewScrubbing) {
        dom.pcapViewScrubber.value = String(pcapActive ? pos : 0);
        dom.pcapViewCur.textContent = formatTimecode(pcapActive ? pos : 0);
      }
      dom.pcapViewDur.textContent = formatTimecode(dur);
      dom.pcapViewSpeed.textContent = `${p.speed || 1}x`;

      if (loaded) {
        dom.pcapMetaFile.textContent = p.filename || "\u2014";
        dom.pcapMetaPackets.textContent = String(p.packet_count || 0);
        dom.pcapMetaDuration.textContent = formatTimecode(dur);
        dom.pcapMetaPosition.textContent = formatTimecode(pos);
        dom.pcapMetaSpeed.textContent = `${p.speed || 1}x`;
        dom.pcapMetaState.textContent = p.playing ? "Playing" : "Paused";
      }

      if (densityChart) {
        const bins = [];
        const stft = frame.analysis && frame.analysis.dsp && frame.analysis.dsp.stft;
        if (pcapActive && stft && stft.power_db && stft.power_db.length > 2 && stft.times && stft.times.length > 1) {
          const nCols = stft.times.length;
          const peaks = [];
          for (let c = 0; c < nCols; c++) {
            let mx = -90;
            for (let r = 1; r < stft.power_db.length; r++) {
              if (stft.power_db[r][c] > mx) mx = stft.power_db[r][c];
            }
            peaks.push(mx);
          }
          const minP = Math.min(...peaks);
          const spanP = Math.max(1, Math.max(...peaks) - minP);
          const sorted = peaks.slice().sort((a, b) => a - b);
          const med = sorted[Math.floor(sorted.length / 2)] || minP;
          peaks.forEach((pk) => {
            const norm = (pk - minP) / spanP;
            const sev = pk >= med + 10 ? "critical" : pk >= med + 5 ? "warning" : "normal";
            bins.push({ value: norm, severity: sev });
          });
        } else if (pcapActive) {
          for (let i = 0; i < 28; i++) bins.push({ value: 0.25, severity: "normal" });
        }
        densityChart.setData(bins, pos / dur, dur, pcapActive);
      }

      const alerts = pcapActive ? (frame.alerts || []).slice(0, 20) : [];
      dom.pcapMarkerCount.textContent = String(alerts.length);
      const mSig = JSON.stringify([loaded, frame.mode, p.filename || "", alerts.map((a) => [a.id, a.message])]);
      if (mSig !== sigs.markers) {
        sigs.markers = mSig;
        if (!loaded) {
          dom.pcapMarkerList.innerHTML = `<li class="empty-state">No PCAP capture loaded \u2014 drop a .pcap file above or load the built-in sample capture to inspect markers.</li>`;
        } else if (!pcapActive) {
          dom.pcapMarkerList.innerHTML = `<li class="empty-state">Capture loaded (${ctx.escapeHtml(p.filename || "capture.pcap")}) \u2014 switch to PCAP mode to inspect markers.</li>`;
        } else if (!alerts.length) {
          dom.pcapMarkerList.innerHTML = `<li class="empty-state">No anomaly markers detected in the current window.</li>`;
        } else {
          dom.pcapMarkerList.innerHTML = alerts
            .map((a) => `
              <li class="defense-row clickable" data-flow-id="${ctx.escapeHtml(a.flow_id || "")}">
                <span class="panel-meta mono">${ctx.formatTime(a.timestamp)}</span>
                <span class="badge ${a.severity === "critical" ? "badge-critical" : "badge-suspect"}">${ctx.escapeHtml((a.classification || "").replace(/_/g, " "))}</span>
                <span class="mono defense-ip">${ctx.escapeHtml(a.src_ip || "")}</span>
                <span class="defense-reason">${ctx.escapeHtml(a.message || "")}</span>
                <span class="panel-meta mono">P=${Number(a.p_score || 0).toFixed(0)}</span>
                <span class="panel-meta mono">${Number(a.dominant_freq || 0).toFixed(2)} Hz</span>
                <span class="defense-rb"><span class="panel-meta">Inspect</span></span>
              </li>`)
            .join("");
        }
      }
    }

    function render(frame) {
      latestFrame = frame;
      const c = frame.containment || {};
      const mode = c.mode || "semi_auto";
      const meta = MODE_META[mode] || MODE_META.semi_auto;
      const posture = mode === "armed_auto"
        ? "armed"
        : ((frame.kpis && frame.kpis.critical_count > 0) ? "critical" : "nominal");
      dom.appShell.dataset.posture = posture;
      dom.containModePill.textContent = meta.label;
      dom.containModePill.className = `mode-pill ${meta.cls}`;
      dom.railModeTag.textContent = (frame.mode || "sim").toUpperCase();
      dom.railBackendTag.textContent = backendLabel(c);
      dom.railUptime.textContent = formatUptime(frame.uptime_sec);

      renderOverview(frame);
      renderContainmentView(frame);
      renderPcapView(frame);
      if (currentView === "incidents" && !fullAuditCache.length) {
        renderAuditSection(c.audit_log || []);
      }
    }

    const initialHash = (window.location.hash || "").replace("#", "");
    switchView(VALID_VIEWS.includes(initialHash) ? initialHash : "overview");

    return {
      switchView,
      render,
      runTest,
      reposition: repositionAll,
      currentView: () => currentView,
      getManualAction: () => manualAction,
      setManualAction: (action) => {
        const want = action === "SHAPE" ? "SHAPE" : "DROP";
        manualAction = want;
        manualActionSeg.sync((b) => b.dataset.action === want);
        if (dom.manualBlockSubmitBtn) {
          dom.manualBlockSubmitBtn.textContent = want === "SHAPE" ? "Shape IP" : "Drop IP";
        }
      },
      sparkChart,
      densityChart,
    };
  }

  global.SpectralWorkspace = { init };
})(window);
